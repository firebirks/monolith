//! A reader of fixed layouts.

use crate::IdentityError;

/// Reads fields of a fixed layout from the front of a byte string. Every
/// read that runs past the end fails with [`IdentityError::Malformed`].
pub(crate) struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], IdentityError> {
        let (head, rest) = self
            .rest
            .split_first_chunk::<N>()
            .ok_or(IdentityError::Malformed)?;
        self.rest = rest;
        Ok(*head)
    }

    pub(crate) fn byte(&mut self) -> Result<u8, IdentityError> {
        let [byte] = self.array::<1>()?;
        Ok(byte)
    }

    pub(crate) fn u64(&mut self) -> Result<u64, IdentityError> {
        Ok(u64::from_be_bytes(self.array::<8>()?))
    }

    /// Succeeds only if every byte was read.
    pub(crate) fn finish(self) -> Result<(), IdentityError> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(IdentityError::Malformed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_fields_in_order_and_requires_the_end() {
        let bytes = [1, 0, 0, 0, 0, 0, 0, 2, 3, 4];
        let mut reader = Reader::new(&bytes);
        assert_eq!(reader.byte().unwrap(), 1);
        assert_eq!(reader.u64().unwrap(), 0x0000_0000_0000_0203);
        assert_eq!(reader.array::<1>().unwrap(), [4]);
        reader.finish().unwrap();
    }

    #[test]
    fn short_and_long_input_are_malformed() {
        let mut reader = Reader::new(&[1, 2]);
        assert_eq!(reader.array::<3>(), Err(IdentityError::Malformed));
        let reader = Reader::new(&[1]);
        assert_eq!(reader.finish(), Err(IdentityError::Malformed));
    }
}
