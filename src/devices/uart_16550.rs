#![allow(unused)]

use core::convert::TryInto;

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
use crate::syscall::io::Pio;
use crate::syscall::io::{Io, MmioPtr, ReadOnly};

bitflags! {
    /// Interrupt enable flags
    struct IntEnFlags: u8 {
        const RECEIVED = 1;
        const SENT = 1 << 1;
        const ERRORED = 1 << 2;
        const STATUS_CHANGE = 1 << 3;
        // 4 to 7 are unused
    }
}

bitflags! {
    /// Line status flags
    struct LineStsFlags: u8 {
        const INPUT_FULL = 1;
        // 1 to 4 unknown
        const OUTPUT_EMPTY = 1 << 5;
        // 6 and 7 unknown
    }
}

#[allow(dead_code)]
pub struct SerialPort<T: Io> {
    /// Data register, read to receive, write to send
    data: T,
    /// Interrupt enable
    int_en: T,
    /// FIFO control
    fifo_ctrl: T,
    /// Line control
    line_ctrl: T,
    /// Modem control
    modem_ctrl: T,
    /// Line status
    line_sts: ReadOnly<T>,
    /// Modem status
    modem_sts: ReadOnly<T>,
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
impl SerialPort<Pio<u8>> {
    pub const fn new(base: u16) -> SerialPort<Pio<u8>> {
        SerialPort {
            data: Pio::new(base),
            int_en: Pio::new(base + 1),
            fifo_ctrl: Pio::new(base + 2),
            line_ctrl: Pio::new(base + 3),
            modem_ctrl: Pio::new(base + 4),
            line_sts: ReadOnly::new(Pio::new(base + 5)),
            modem_sts: ReadOnly::new(Pio::new(base + 6)),
        }
    }

    /// Whether a UART may be behind these ports. `false` rules one out but `true` still needs `init()`.
    pub fn is_present(&self) -> bool {
        // Ports that no device claims read as 0xFF which would be
        // every line status flag at once, errors included.
        self.line_sts.read() != 0xFF
    }
}

impl<T> SerialPort<MmioPtr<T>>
where
    MmioPtr<T>: Io,
{
    #[allow(dead_code)]
    pub unsafe fn new(base: usize) -> SerialPort<MmioPtr<T>> {
        unsafe {
            let ptr = base as *mut T;
            SerialPort {
                data: MmioPtr::new(ptr),
                int_en: MmioPtr::new(ptr.add(1)),
                fifo_ctrl: MmioPtr::new(ptr.add(2)),
                line_ctrl: MmioPtr::new(ptr.add(3)),
                modem_ctrl: MmioPtr::new(ptr.add(4)),
                line_sts: ReadOnly::new(MmioPtr::new(ptr.add(5))),
                modem_sts: ReadOnly::new(MmioPtr::new(ptr.add(6))),
            }
        }
    }
}

impl<T: Io> SerialPort<T>
where
    T::Value: From<u8> + TryInto<u8>,
{
    pub fn init(&mut self) -> Result<(), ()> {
        unsafe {
            //TODO: Cleanup
            // FIXME: Fix UB if unaligned

            // Disable all interrupts
            self.int_en.write(0x00.into());

            // Set baud rate divisor
            self.line_ctrl.write(0x80.into());
            // Set divisor to 1 (115200 baud)
            self.data.write(0x01.into());
            self.int_en.write(0x00.into());

            // Use 8 data bits, no parity, one stop bit
            self.line_ctrl.write(0x03.into());

            // Enable and clear FIFOs with 14-byte threshold
            self.fifo_ctrl.write(0xC7.into());

            // IRQs enabled, RTS/DSR set
            self.modem_ctrl.write(0x0B.into());

            // Enable loopback
            self.modem_ctrl.write(0x1E.into());
            // Perform loopback test with even/odd pattern
            for &byte in &[0x55, 0xAA] {
                // Write loopback byte
                self.data.write(byte.into());

                // Wait for INPUT_FULL flag
                for _ in 0..1_000 {
                    if self.line_sts().contains(LineStsFlags::INPUT_FULL) {
                        break;
                    }
                }

                // Read loopback byte
                let loopback = self.data.read();
                if loopback != byte.into() {
                    return Err(());
                }
            }

            // Enable DTR, RTS, OUT1, and OUT2, disable loopback
            self.modem_ctrl.write(0x0F.into());
            // Enable receive interrupt
            self.int_en.write(0x01.into());
        }

        Ok(())
    }

    fn line_sts(&self) -> LineStsFlags {
        LineStsFlags::from_bits_truncate(
            (self.line_sts.read() & 0xFF.into()).try_into().unwrap_or(0),
        )
    }

    pub fn receive(&mut self) -> Option<u8> {
        if self.line_sts().contains(LineStsFlags::INPUT_FULL) {
            Some((self.data.read() & 0xFF.into()).try_into().unwrap_or(0))
        } else {
            None
        }
    }

    pub fn send(&mut self, data: u8) {
        while !self.line_sts().contains(LineStsFlags::OUTPUT_EMPTY) {}
        self.data.write(data.into())
    }

    pub fn write(&mut self, buf: &[u8]) {
        for &b in buf {
            match b {
                8 | 0x7F => {
                    self.send(8);
                    self.send(b' ');
                    self.send(8);
                }
                b'\n' => {
                    self.send(b'\r');
                    self.send(b'\n');
                }
                _ => {
                    self.send(b);
                }
            }
        }
    }
}
