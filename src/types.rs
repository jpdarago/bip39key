use anyhow::Result as AnyhowResult;

pub type Result<T> = AnyhowResult<T>;
pub type ByteCursor = std::io::Cursor<Vec<u8>>;

/// A packet buffer that clears its backing allocation on early returns too.
pub(crate) struct SecretCursor(ByteCursor);

impl SecretCursor {
    pub fn with_capacity(capacity: usize) -> Self {
        Self(ByteCursor::new(Vec::with_capacity(capacity)))
    }
}

impl std::ops::Deref for SecretCursor {
    type Target = ByteCursor;

    fn deref(&self) -> &ByteCursor {
        &self.0
    }
}

impl std::ops::DerefMut for SecretCursor {
    fn deref_mut(&mut self) -> &mut ByteCursor {
        &mut self.0
    }
}

impl Drop for SecretCursor {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.0.get_mut().zeroize();
    }
}
