#![allow(clippy::unwrap_used, reason = "test assertions")]

use integrity_guard::integrity::sha256_reader;
use std::io::{self, Read};

#[test]
fn known_sha256_vectors() {
    let (digest, size) = sha256_reader(io::empty()).unwrap();
    assert_eq!(
        digest,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(size, 0);
    let (digest, size) = sha256_reader(b"abc".as_slice()).unwrap();
    assert_eq!(
        digest,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(size, 3);
}

#[test]
fn hashes_across_buffer_boundaries() {
    let input = vec![b'a'; 1_000_000];
    let (digest, size) = sha256_reader(input.as_slice()).unwrap();
    assert_eq!(
        digest,
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );
    assert_eq!(size, 1_000_000);
}

#[test]
fn read_error_keeps_its_kind() {
    struct Denied;
    impl Read for Denied {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "synthetic"))
        }
    }
    assert_eq!(
        sha256_reader(Denied).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
}

#[test]
fn invalid_reader_length_is_error_not_panic() {
    struct Invalid;
    impl Read for Invalid {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Ok(usize::MAX)
        }
    }
    assert_eq!(
        sha256_reader(Invalid).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn interrupted_read_is_retried() {
    struct InterruptedOnce(bool);
    impl Read for InterruptedOnce {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            if self.0 {
                Ok(0)
            } else {
                self.0 = true;
                Err(io::Error::from(io::ErrorKind::Interrupted))
            }
        }
    }
    assert_eq!(
        sha256_reader(InterruptedOnce(false)).unwrap(),
        sha256_reader(io::empty()).unwrap()
    );
}
