//! Service-wide registrations. Only the worker borrows and returns whole buffers.

use std::io;

use windows_sys::Win32::{
    Foundation::{ERROR_NO_SYSTEM_RESOURCES, ERROR_OUTOFMEMORY},
    Networking::WinSock::{WSA_NOT_ENOUGH_MEMORY, WSAENOBUFS},
};

use super::{
    super::resources::{Api, RegisteredBuffer},
    RioSettings,
};

#[cfg(test)]
#[path = "../../../unit_tests/tcp/rio/engine/pool_tests.rs"]
mod tests;

pub(super) struct BufferPool {
    api: Api,
    settings: RioSettings,
    created: usize,
    idle: Vec<RegisteredBuffer>,
    // Retired connections can still have a readable result or a loan in another thread.
    retired: Vec<RegisteredBuffer>,
}

impl BufferPool {
    pub(super) fn new(api: Api, settings: RioSettings) -> Self {
        Self {
            api,
            settings,
            created: 0,
            idle: Vec::new(),
            retired: Vec::new(),
        }
    }

    fn reclaim_retired(&mut self) {
        let mut index = 0;
        while index < self.retired.len() {
            if self.retired[index].reclaim() {
                self.idle.push(self.retired.swap_remove(index));
            } else {
                index += 1;
            }
        }
    }

    fn available(&self) -> usize {
        self.settings.max_buffers - self.created + self.idle.len()
    }

    // Stage registrations in the pool first. On partial failure every successful registration
    // remains idle and accounted for, and the caller has not acquired a partial lease.
    fn prepare(
        &mut self,
        count: usize,
        mut register: impl FnMut(Api, u32) -> io::Result<RegisteredBuffer>,
    ) -> io::Result<()> {
        if self.idle.len() >= count {
            return Ok(());
        }
        let missing = count - self.idle.len();
        if missing > self.settings.max_buffers - self.created {
            return Err(io::Error::from_raw_os_error(WSAENOBUFS));
        }
        // Reserve room for all outstanding leases to return, not just the current shortfall.
        self.idle
            .try_reserve(self.created + missing - self.idle.len())
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        for _ in 0..missing {
            self.idle.push(register(self.api, self.settings.buffer_size)?);
            self.created += 1;
        }
        Ok(())
    }

    pub(super) fn connection(&mut self) -> io::Result<[RegisteredBuffer; 2]> {
        self.reclaim_retired();
        let previous = self.idle.len();
        self.prepare(2, RegisteredBuffer::new)?;
        // Protocol and TLS callbacks may inspect the entire allocation. Fresh buffers are already zeroed.
        for buffer in &mut self.idle[previous.saturating_sub(2)..previous] {
            buffer.bytes_mut().fill(0);
        }
        Ok([self.idle.pop().unwrap(), self.idle.pop().unwrap()])
    }

    pub(super) fn tls_pair(&mut self, downstream: bool) -> io::Result<Option<[RegisteredBuffer; 2]>> {
        self.reclaim_retired();
        // Don't spend the last pair on a downstream before it can open its first upstream.
        let needed = if downstream { 4 } else { 2 };
        if self.available() < self.settings.low_watermark.max(needed) {
            return Ok(None);
        }
        // Unlike transparent slots, TLS loans expose the allocation to callbacks.
        match self.connection() {
            Ok(pair) => Ok(Some(pair)),
            Err(error) if resource_shortage(&error) => Ok(None),
            Err(error) => Err(error),
        }
    }

    // Both sockets keep their original pair. Decide once, before taking any extra slots,
    // and never resize an active pipeline or change the socket's declared RQ capacity.
    pub(super) fn extensions(&mut self) -> io::Result<[Vec<RegisteredBuffer>; 2]> {
        let extra = 4 * (self.settings.depth as usize - 1);
        if extra == 0 {
            return Ok(Default::default());
        }
        self.reclaim_retired();
        if self.available() < self.settings.low_watermark.max(extra) {
            return Ok(Default::default());
        }
        let per_direction = extra / 2;
        let mut extensions = [Vec::new(), Vec::new()];
        for buffers in &mut extensions {
            if buffers.try_reserve_exact(per_direction + 2).is_err() {
                return Ok(Default::default());
            }
        }
        if let Err(error) = self.prepare(extra, RegisteredBuffer::new) {
            return if resource_shortage(&error) {
                Ok(Default::default())
            } else {
                Err(error)
            };
        }
        for buffers in &mut extensions {
            buffers.extend(self.idle.drain(self.idle.len() - per_direction..));
        }
        Ok(extensions)
    }

    pub(super) fn release(&mut self, buffers: impl IntoIterator<Item = RegisteredBuffer>) {
        for mut buffer in buffers {
            if buffer.reclaim() {
                self.idle.push(buffer);
            } else {
                self.retired.push(buffer);
            }
        }
    }
}

fn resource_shortage(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::OutOfMemory
        || error.raw_os_error().is_some_and(|code| {
            matches!(code, WSAENOBUFS | WSA_NOT_ENOUGH_MEMORY)
                || matches!(code as u32, ERROR_NO_SYSTEM_RESOURCES | ERROR_OUTOFMEMORY)
        })
}
