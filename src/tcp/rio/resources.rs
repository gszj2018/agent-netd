//! Winsock and IOCP resource ownership. All native requests and queues are worker-local.

use std::{
    ffi::c_void,
    io, mem,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::windows::io::{AsRawHandle, AsRawSocket, FromRawHandle, OwnedHandle},
    ptr,
    sync::{Arc, Mutex, MutexGuard},
};

use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use windows_sys::{
    Win32::{
        Foundation::{ERROR_CONNECTION_REFUSED, INVALID_HANDLE_VALUE, WAIT_TIMEOUT},
        Networking::WinSock::{
            LPFN_ACCEPTEX, LPFN_CONNECTEX, LPFN_RIODEREGISTERBUFFER, LPFN_RIORECEIVE, LPFN_RIOSEND, RIO_BUF,
            RIO_BUFFERID, RIO_CORRUPT_CQ, RIO_CQ, RIO_EXTENSION_FUNCTION_TABLE, RIO_IOCP_COMPLETION, RIO_MSG_DEFER,
            RIO_NOTIFICATION_COMPLETION, RIO_NOTIFICATION_COMPLETION_0, RIO_NOTIFICATION_COMPLETION_0_1, RIO_RQ,
            RIORESULT, SIO_GET_EXTENSION_FUNCTION_POINTER, SIO_GET_MULTIPLE_EXTENSION_FUNCTION_POINTER,
            SO_UPDATE_ACCEPT_CONTEXT, SO_UPDATE_CONNECT_CONTEXT, SOCKADDR_STORAGE, SOCKET, SOCKET_ERROR, SOL_SOCKET,
            WSA_IO_INCOMPLETE, WSA_IO_PENDING, WSAECONNREFUSED, WSAEINVAL, WSAENOTSOCK, WSAEOPNOTSUPP, WSAGetLastError,
            WSAGetOverlappedResult, WSAID_ACCEPTEX, WSAID_CONNECTEX, WSAID_MULTIPLE_RIO, WSAIoctl, setsockopt,
        },
        System::IO::{CreateIoCompletionPort, GetQueuedCompletionStatus, OVERLAPPED, PostQueuedCompletionStatus},
    },
    core::GUID,
};

#[cfg(test)]
#[path = "../../unit_tests/tcp/rio/resources_tests.rs"]
mod tests;

// The SDK defines RIO_INVALID_BUFFERID as (RIO_BUFFERID)0xFFFFFFFF.
const INVALID_BUFFER_ID: RIO_BUFFERID = u32::MAX as RIO_BUFFERID;
const WAKE_KEY: usize = 1;
const CQ_KEY: usize = 2;
const NATIVE_KEY: usize = 3;
const ACCEPT_ADDRESS_SIZE: usize = mem::size_of::<SOCKADDR_STORAGE>() + 16;

fn last_socket_error() -> io::Error {
    // SAFETY: WSAGetLastError reads the calling thread's last Winsock error.
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}

pub(super) fn registered_socket(domain: Domain) -> io::Result<Socket> {
    Socket::new(domain, Type::STREAM.registered_io(), Some(Protocol::TCP))
}

pub(super) fn bind(address: SocketAddr) -> io::Result<Socket> {
    let socket = registered_socket(Domain::for_address(address))?;
    socket.bind(&address.into())?;
    socket.listen(128)?;
    Ok(socket)
}

pub(super) fn local_addr(socket: &Socket) -> io::Result<SocketAddr> {
    socket.local_addr()?.as_socket().ok_or_else(invalid_completion)
}

pub(super) fn peer_addr(socket: &Socket) -> io::Result<SocketAddr> {
    socket.peer_addr()?.as_socket().ok_or_else(invalid_completion)
}

pub(super) fn invalid_completion() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "unexpected Windows TCP completion")
}

#[derive(Clone, Copy)]
pub(super) struct Api(RIO_EXTENSION_FUNCTION_TABLE);

impl Api {
    pub(super) fn load() -> io::Result<Self> {
        let socket = registered_socket(Domain::IPV4)?;
        let size = mem::size_of::<RIO_EXTENSION_FUNCTION_TABLE>() as u32;
        let mut table = RIO_EXTENSION_FUNCTION_TABLE {
            cbSize: size,
            ..Default::default()
        };
        extension(
            &socket,
            SIO_GET_MULTIPLE_EXTENSION_FUNCTION_POINTER,
            &WSAID_MULTIPLE_RIO,
            &mut table,
        )?;
        if table.cbSize < size
            || table.RIOReceive.is_none()
            || table.RIOSend.is_none()
            || table.RIOCloseCompletionQueue.is_none()
            || table.RIOCreateCompletionQueue.is_none()
            || table.RIOCreateRequestQueue.is_none()
            || table.RIODequeueCompletion.is_none()
            || table.RIODeregisterBuffer.is_none()
            || table.RIONotify.is_none()
            || table.RIORegisterBuffer.is_none()
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "incomplete RIO extension function table",
            ));
        }
        Ok(Self(table))
    }
}

// Only used for the documented, typed Winsock extension outputs below.
fn extension<T>(socket: &Socket, code: u32, guid: &GUID, output: &mut T) -> io::Result<()> {
    let mut returned = 0;
    let size = mem::size_of::<T>() as u32;
    // SAFETY: The live socket, GUID, and correctly typed writable output remain valid
    // for this synchronous extension lookup. The call does not retain them.
    let status = unsafe {
        WSAIoctl(
            socket.as_raw_socket() as SOCKET,
            code,
            ptr::from_ref(guid).cast(),
            mem::size_of::<GUID>() as u32,
            ptr::from_mut(output).cast(),
            size,
            &mut returned,
            ptr::null_mut(),
            None,
        )
    };
    if status == SOCKET_ERROR {
        return Err(last_socket_error());
    }
    if returned < size {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "incomplete Winsock extension output",
        ));
    }
    Ok(())
}

pub(super) enum Event {
    Wake,
    Completion(usize),
    Native { token: usize, result: io::Result<()> },
    Timeout,
}

pub(super) struct CompletionPort(OwnedHandle);

impl CompletionPort {
    pub(super) fn new() -> io::Result<Self> {
        // SAFETY: INVALID_HANDLE_VALUE requests a new IOCP without attaching a file handle.
        let handle = unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, ptr::null_mut(), 0, 1) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: A successful creation returns a new owned handle.
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(handle) }))
    }

    pub(super) fn associate(&self, socket: &Socket) -> io::Result<()> {
        // SAFETY: Both handles are live. A successful association does not transfer ownership.
        let handle =
            unsafe { CreateIoCompletionPort(socket.as_raw_socket() as _, self.0.as_raw_handle(), NATIVE_KEY, 0) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(super) fn wake(&self) -> io::Result<()> {
        // SAFETY: The owned port is live; this control packet carries no pointer to memory.
        if unsafe { PostQueuedCompletionStatus(self.0.as_raw_handle(), 0, WAKE_KEY, ptr::null()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(super) fn wait(&self, timeout_ms: u32) -> io::Result<Event> {
        let mut bytes = 0;
        let mut key = 0;
        let mut overlapped = ptr::null_mut();
        // SAFETY: The owned port and all output parameters remain valid for this call.
        // A bounded blocking wait lets the worker observe even a failed control wakeup.
        let status = unsafe {
            GetQueuedCompletionStatus(
                self.0.as_raw_handle(),
                &mut bytes,
                &mut key,
                &mut overlapped,
                timeout_ms,
            )
        };
        let result = if status == 0 {
            let error = io::Error::last_os_error();
            if overlapped.is_null() {
                return if error.raw_os_error() == Some(WAIT_TIMEOUT as i32) {
                    Ok(Event::Timeout)
                } else {
                    Err(error)
                };
            }
            Err(error)
        } else {
            Ok(())
        };
        match key {
            WAKE_KEY if overlapped.is_null() => result.map(|()| Event::Wake),
            CQ_KEY if !overlapped.is_null() => result.map(|()| Event::Completion(overlapped as usize)),
            NATIVE_KEY if !overlapped.is_null() => Ok(Event::Native {
                token: overlapped as usize,
                result,
            }),
            _ => Err(invalid_completion()),
        }
    }
}

struct NativeMemory {
    overlapped: OVERLAPPED,
    addresses: [u8; 2 * ACCEPT_ADDRESS_SIZE],
    address: Option<SockAddr>,
    bytes: u32,
}

pub(super) struct NativeRequest {
    memory: *mut NativeMemory,
    port: Arc<CompletionPort>,
    token: usize,
    pending: bool,
}

impl NativeRequest {
    fn new(port: Arc<CompletionPort>, address: Option<SockAddr>) -> Self {
        let memory = Box::into_raw(Box::new(NativeMemory {
            overlapped: OVERLAPPED::default(),
            addresses: [0; 2 * ACCEPT_ADDRESS_SIZE],
            address,
            bytes: 0,
        }));
        // SAFETY: The allocation is live, and this computes the field's address without borrowing it.
        let token = unsafe { ptr::addr_of_mut!((*memory).overlapped) } as usize;
        Self {
            memory,
            port,
            token,
            pending: false,
        }
    }

    pub(super) fn accept(port: Arc<CompletionPort>, listener: &Socket, socket: &Socket) -> io::Result<Self> {
        let mut function: LPFN_ACCEPTEX = None;
        extension(
            listener,
            SIO_GET_EXTENSION_FUNCTION_POINTER,
            &WSAID_ACCEPTEX,
            &mut function,
        )?;
        let function = function.ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "AcceptEx unavailable"))?;
        let mut request = Self::new(port, None);
        let memory = request.memory;
        // SAFETY: Both sockets are live, the listener is IOCP-associated, and the accepted
        // socket is unbound. The output buffer, byte count and OVERLAPPED have stable
        // addresses and remain allocated until the matching IOCP packet is dequeued.
        let status = unsafe {
            function(
                listener.as_raw_socket() as SOCKET,
                socket.as_raw_socket() as SOCKET,
                ptr::addr_of_mut!((*memory).addresses).cast(),
                0,
                ACCEPT_ADDRESS_SIZE as u32,
                ACCEPT_ADDRESS_SIZE as u32,
                ptr::addr_of_mut!((*memory).bytes),
                ptr::addr_of_mut!((*memory).overlapped),
            )
        };
        request.submitted(status)?;
        Ok(request)
    }

    pub(super) fn connect(port: Arc<CompletionPort>, socket: &Socket, address: SocketAddr) -> io::Result<Self> {
        let mut function: LPFN_CONNECTEX = None;
        extension(
            socket,
            SIO_GET_EXTENSION_FUNCTION_POINTER,
            &WSAID_CONNECTEX,
            &mut function,
        )?;
        let function = function.ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "ConnectEx unavailable"))?;
        let local = SocketAddr::new(
            match address {
                SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            },
            0,
        );
        socket.bind(&local.into())?;
        port.associate(socket)?;
        let mut request = Self::new(port, Some(address.into()));
        let memory = request.memory;
        // SAFETY: The live socket is bound and IOCP-associated. The address, byte count,
        // and OVERLAPPED are kept in a stable allocation until completion. No data is sent.
        let status = unsafe {
            let address = (*memory).address.as_ref().unwrap();
            function(
                socket.as_raw_socket() as SOCKET,
                address.as_ptr().cast(),
                address.len(),
                ptr::null(),
                0,
                ptr::addr_of_mut!((*memory).bytes),
                ptr::addr_of_mut!((*memory).overlapped),
            )
        };
        request.submitted(status)?;
        Ok(request)
    }

    fn submitted(&mut self, status: i32) -> io::Result<()> {
        if status == 0 {
            let error = last_socket_error();
            if error.raw_os_error() != Some(WSA_IO_PENDING) {
                return Err(error);
            }
        }
        // No skip-on-success mode is set: even immediate success produces an IOCP packet.
        self.pending = true;
        Ok(())
    }

    pub(super) fn token(&self) -> usize {
        self.token
    }

    pub(super) fn complete(mut self, socket: Option<&Socket>, result: io::Result<()>) -> io::Result<()> {
        // The worker has matched this request's IOCP packet; the kernel no longer borrows its memory.
        self.pending = false;
        let Err(mut error) = result else { return Ok(()) };
        // Preserve a known connection refusal even if the provider cannot query the
        // overlapped result on this registered socket.
        if error.raw_os_error() == Some(ERROR_CONNECTION_REFUSED as i32) {
            return Err(io::Error::from_raw_os_error(WSAECONNREFUSED));
        }
        if let Some(socket) = socket {
            let mut bytes = 0;
            let mut flags = 0;
            // SAFETY: This request has completed on the live originating socket. All
            // arguments are valid, and fWait=false prevents blocking the worker.
            if unsafe {
                WSAGetOverlappedResult(
                    socket.as_raw_socket() as SOCKET,
                    ptr::addr_of!((*self.memory).overlapped),
                    &mut bytes,
                    0,
                    &mut flags,
                )
            } == 0
            {
                let winsock = last_socket_error();
                if !matches!(
                    winsock.raw_os_error(),
                    Some(WSA_IO_INCOMPLETE | WSAEINVAL | WSAENOTSOCK | WSAEOPNOTSUPP)
                ) {
                    error = winsock;
                }
            }
        }
        // IOCP can report a Win32 error instead of the corresponding Winsock error.
        if error.raw_os_error() == Some(ERROR_CONNECTION_REFUSED as i32) {
            error = io::Error::from_raw_os_error(WSAECONNREFUSED);
        }
        Err(error)
    }
}

impl Drop for NativeRequest {
    fn drop(&mut self) {
        if self.pending {
            // Fatal exit: a queued or outstanding operation may still reference both.
            mem::forget(self.port.clone());
        } else {
            // SAFETY: No pending native request refers to this allocation.
            drop(unsafe { Box::from_raw(self.memory) });
        }
    }
}

pub(super) fn update_accept_context(socket: &Socket, listener: &Socket) -> io::Result<()> {
    let listener = listener.as_raw_socket() as SOCKET;
    // SAFETY: Both handles are live and the AcceptEx request has completed. Winsock
    // consumes the listener handle value synchronously and does not borrow this variable.
    let status = unsafe {
        setsockopt(
            socket.as_raw_socket() as SOCKET,
            SOL_SOCKET,
            SO_UPDATE_ACCEPT_CONTEXT,
            ptr::from_ref(&listener).cast(),
            mem::size_of::<SOCKET>() as i32,
        )
    };
    if status == SOCKET_ERROR {
        Err(last_socket_error())
    } else {
        Ok(())
    }
}

pub(super) fn update_connect_context(socket: &Socket) -> io::Result<()> {
    // SAFETY: The socket is live and ConnectEx has completed; this option needs no value.
    let status = unsafe {
        setsockopt(
            socket.as_raw_socket() as SOCKET,
            SOL_SOCKET,
            SO_UPDATE_CONNECT_CONTEXT,
            ptr::null(),
            0,
        )
    };
    if status == SOCKET_ERROR {
        Err(last_socket_error())
    } else {
        Ok(())
    }
}

pub(super) struct CompletionQueue {
    api: Api,
    port: Arc<CompletionPort>,
    id: RIO_CQ,
    notification: *mut OVERLAPPED,
    armed: bool,
    live_queues: u32,
}

impl CompletionQueue {
    pub(super) fn new(api: Api, port: Arc<CompletionPort>, capacity: u32) -> io::Result<Self> {
        let notification = Box::into_raw(Box::<OVERLAPPED>::default());
        let settings = RIO_NOTIFICATION_COMPLETION {
            Type: RIO_IOCP_COMPLETION,
            Anonymous: RIO_NOTIFICATION_COMPLETION_0 {
                Iocp: RIO_NOTIFICATION_COMPLETION_0_1 {
                    IocpHandle: port.0.as_raw_handle(),
                    CompletionKey: CQ_KEY as *mut c_void,
                    Overlapped: notification.cast(),
                },
            },
        };
        // SAFETY: The API table was validated; the IOCP and stable notification allocation
        // are owned by the queue until notification processing has stopped.
        let id = unsafe { api.0.RIOCreateCompletionQueue.unwrap()(capacity, &settings) };
        if id == 0 {
            let error = last_socket_error();
            // SAFETY: No queue was created, so the allocation has not been retained by RIO.
            drop(unsafe { Box::from_raw(notification) });
            return Err(error);
        }
        Ok(Self {
            api,
            port,
            id,
            notification,
            armed: false,
            live_queues: 0,
        })
    }

    pub(super) fn request_queue(&mut self, socket: &Socket, context: usize, depth: u32) -> io::Result<RIO_RQ> {
        // Winsock enforces the actual fixed CQ capacity, including queues still closing.
        // SAFETY: Both socket and CQ are live and worker-owned. The context is opaque,
        // never dereferenced. The RQ's lifetime is bounded by the socket.
        let rq = unsafe {
            self.api.0.RIOCreateRequestQueue.unwrap()(
                socket.as_raw_socket() as SOCKET,
                depth,
                1,
                depth,
                1,
                self.id,
                self.id,
                context as *const c_void,
            )
        };
        if rq == 0 {
            return Err(last_socket_error());
        }
        self.live_queues += 1;
        Ok(rq)
    }

    pub(super) fn release(&mut self) {
        // The socket has been closed and all submitted RQ completions have been consumed.
        self.live_queues = self.live_queues.checked_sub(1).expect("RIO queue count underflow");
    }

    pub(super) fn armed(&self) -> bool {
        self.armed
    }

    pub(super) fn arm(&mut self) -> io::Result<()> {
        if !self.armed {
            // SAFETY: The worker owns the CQ and no notification is already outstanding.
            self.armed = true;
            let status = unsafe { self.api.0.RIONotify.unwrap()(self.id) };
            if status != 0 {
                return Err(io::Error::from_raw_os_error(status));
            }
        }
        Ok(())
    }

    pub(super) fn notified(&mut self, token: usize) -> io::Result<()> {
        if !self.armed || token != self.notification as usize {
            return Err(invalid_completion());
        }
        self.armed = false;
        Ok(())
    }

    pub(super) fn dequeue(&self, buffer: &mut [RIORESULT]) -> io::Result<usize> {
        // SAFETY: The worker exclusively owns the CQ, and the output array has the supplied capacity.
        let count =
            unsafe { self.api.0.RIODequeueCompletion.unwrap()(self.id, buffer.as_mut_ptr(), buffer.len() as u32) };
        if count == RIO_CORRUPT_CQ || count as usize > buffer.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid RIO completion queue",
            ));
        }
        Ok(count as usize)
    }
}

impl Drop for CompletionQueue {
    fn drop(&mut self) {
        if self.live_queues != 0 || self.armed {
            // Fatal exit: the queue or its notification may still be referenced by
            // outstanding operations. Retain the native queue, allocation and port.
            mem::forget(self.port.clone());
            return;
        }
        // SAFETY: The worker is the sole owner of the queue. All RQs and notifications
        // have been drained, so the system no longer references the allocation.
        unsafe {
            self.api.0.RIOCloseCompletionQueue.unwrap()(self.id);
            drop(Box::from_raw(self.notification));
        }
    }
}

// Only idle or completed registered memory is accessible through this slot. The
// native registration retains a reference even when the stream drops its handle.
pub(super) struct BufferSlot {
    bytes: Mutex<Option<Vec<u8>>>,
}

impl BufferSlot {
    fn new() -> Self {
        Self {
            bytes: Mutex::new(None),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Option<Vec<u8>>> {
        self.bytes.lock().expect("RIO buffer slot mutex poisoned")
    }

    // The stream holds exclusive access and has not published another request.
    // Keep the allocation alive even if the worker closes and deregisters it
    // during the callback. Return ownership before publishing, also on unwind.
    pub(super) fn access<T>(&self, f: impl FnOnce(&mut [u8]) -> T) -> T {
        struct Loan<'a> {
            slot: &'a BufferSlot,
            bytes: Vec<u8>,
        }

        impl Drop for Loan<'_> {
            fn drop(&mut self) {
                let mut slot = self.slot.lock();
                assert!(slot.is_none());
                *slot = Some(mem::take(&mut self.bytes));
            }
        }

        let mut loan = Loan {
            slot: self,
            bytes: self.lock().take().expect("RIO buffer is not available"),
        };
        f(&mut loan.bytes)
    }

    pub(super) fn with_bytes_mut<T>(&self, f: impl FnOnce(&mut [u8]) -> T) -> T {
        f(self.lock().as_mut().expect("RIO buffer is not available"))
    }

    pub(super) fn with_bytes<T>(&self, f: impl FnOnce(&[u8]) -> T) -> T {
        f(self.lock().as_ref().expect("RIO buffer is not available"))
    }
}

struct Memory {
    // Moving the Vec between the worker and its slot never moves its allocation.
    bytes: Option<Vec<u8>>,
    descriptor: Vec<RIO_BUF>,
}

pub(super) struct RegisteredBuffer {
    receive: LPFN_RIORECEIVE,
    send: LPFN_RIOSEND,
    deregister: LPFN_RIODEREGISTERBUFFER,
    id: RIO_BUFFERID,
    capacity: u32,
    memory: Option<Memory>,
    slot: Option<Arc<BufferSlot>>,
    pending: bool,
}

impl RegisteredBuffer {
    pub(super) fn new(api: Api, capacity: u32) -> io::Result<Self> {
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(capacity as usize)
            .map_err(|error| io::Error::new(io::ErrorKind::OutOfMemory, error))?;
        bytes.resize(capacity as usize, 0u8);
        // SAFETY: The buffer's allocation is stable, and registration is kept alive until
        // the worker has dequeued all completions that refer to it.
        let id = unsafe { api.0.RIORegisterBuffer.unwrap()(bytes.as_mut_ptr(), capacity) };
        if id == INVALID_BUFFER_ID {
            return Err(last_socket_error());
        }
        let descriptor = vec![RIO_BUF {
            BufferId: id,
            Offset: 0,
            Length: 0,
        }];
        Ok(Self {
            receive: api.0.RIOReceive,
            send: api.0.RIOSend,
            deregister: api.0.RIODeregisterBuffer,
            id,
            capacity,
            memory: Some(Memory {
                bytes: Some(bytes),
                descriptor,
            }),
            slot: None,
            pending: false,
        })
    }

    pub(super) fn capacity(&self) -> u32 {
        self.capacity
    }

    pub(super) fn bytes_mut(&mut self) -> &mut [u8] {
        assert!(!self.pending);
        self.memory.as_mut().unwrap().bytes.as_mut().unwrap()
    }

    // Closing a socket does not revoke a completed read or an application callback's loan.
    // Only exclusive ownership of the old slot lets another connection use the registration.
    pub(super) fn reclaim(&mut self) -> bool {
        assert!(!self.pending);
        let memory = self.memory.as_mut().unwrap();
        if let Some(slot) = &mut self.slot {
            let Some(slot) = Arc::get_mut(slot) else {
                return false;
            };
            let shared = slot.bytes.get_mut().expect("RIO buffer slot mutex poisoned");
            assert_ne!(shared.is_some(), memory.bytes.is_some());
            if memory.bytes.is_none() {
                memory.bytes = shared.take();
            }
            self.slot = None;
        }
        memory.descriptor[0].Offset = 0;
        memory.descriptor[0].Length = 0;
        true
    }

    pub(super) fn share(&mut self) -> Arc<BufferSlot> {
        assert!(!self.pending);
        let slot = self.slot.get_or_insert_with(|| Arc::new(BufferSlot::new()));
        let mut available = slot.lock();
        assert!(available.is_none());
        *available = Some(self.memory.as_mut().unwrap().bytes.take().unwrap());
        slot.clone()
    }

    pub(super) fn submit(
        &mut self,
        rq: RIO_RQ,
        send: bool,
        offset: u32,
        length: u32,
        context: usize,
        defer: bool,
    ) -> io::Result<()> {
        assert!(!self.pending, "RIO buffer already has a pending request");
        assert_ne!(length, 0, "RIO request length must be nonzero");
        assert!(
            offset.checked_add(length).is_some_and(|end| end <= self.capacity()),
            "RIO request exceeds buffer capacity"
        );
        let memory = self.memory.as_mut().unwrap();
        if memory.bytes.is_none() {
            // Reclaim ownership before submitting. No application-side access to the
            // allocation is possible until a completion has been dequeued and shared.
            memory.bytes = Some(self.slot.as_ref().unwrap().lock().take().unwrap());
        }
        let descriptor = &mut memory.descriptor;
        descriptor[0].Offset = offset;
        descriptor[0].Length = length;
        let operation = if send { self.send } else { self.receive }.unwrap();
        let flags = if defer { RIO_MSG_DEFER } else { 0 };
        // SAFETY: The worker owns the live RQ. The descriptor and memory remain valid and
        // untouched while the operation is outstanding. The context is opaque, not a pointer.
        let accepted = unsafe { operation(rq, descriptor.as_ptr(), 1, flags, context as *const c_void) };
        if accepted == 0 {
            let error = last_socket_error();
            if error.raw_os_error() != Some(WSA_IO_PENDING) {
                return Err(error);
            }
        }
        self.pending = true;
        Ok(())
    }

    pub(super) fn complete(&mut self) {
        // The caller has matched the dequeued completion to this outstanding request.
        self.pending = false;
    }
}

impl Drop for RegisteredBuffer {
    fn drop(&mut self) {
        if self.pending {
            // Fatal worker failure: retain memory and its registration until process exit.
            mem::forget(self.memory.take());
        } else {
            // SAFETY: No submitted request still refers to the registration. The
            // allocation is still owned by memory, the retained slot or its scoped loan.
            unsafe { self.deregister.unwrap()(self.id) };
        }
    }
}
