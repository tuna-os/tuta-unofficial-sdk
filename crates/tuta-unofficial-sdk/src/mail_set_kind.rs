//! TS `MailSetKind`: the `folderType` of a Tuta mail set.
//!
//! Every module that tells mail sets apart by kind reads it from here, so a
//! value is written once.

pub(crate) const CUSTOM_FOLDER_TYPE: i64 = 0;
/// What `sync` lists when no folder is named.
pub(crate) const INBOX_FOLDER_TYPE: i64 = 1;
pub(crate) const SENT_FOLDER_TYPE: i64 = 2;
pub(crate) const TRASH_FOLDER_TYPE: i64 = 3;
pub(crate) const ARCHIVE_FOLDER_TYPE: i64 = 4;
pub(crate) const SPAM_FOLDER_TYPE: i64 = 5;
pub(crate) const DRAFT_FOLDER_TYPE: i64 = 6;
pub(crate) const LABEL_FOLDER_TYPE: i64 = 8;
pub(crate) const IMPORTED_FOLDER_TYPE: i64 = 9;
/// The official client never offers it as an import target.
pub(crate) const SCHEDULED_FOLDER_TYPE: i64 = 10;

#[cfg(test)]
mod tests {
    use super::*;

    /// The values are the server's, so they change only when Tuta's do.
    #[test]
    fn values_match_the_official_client() {
        assert_eq!(
            [
                CUSTOM_FOLDER_TYPE,
                INBOX_FOLDER_TYPE,
                SENT_FOLDER_TYPE,
                TRASH_FOLDER_TYPE,
                ARCHIVE_FOLDER_TYPE,
                SPAM_FOLDER_TYPE,
                DRAFT_FOLDER_TYPE,
                LABEL_FOLDER_TYPE,
                IMPORTED_FOLDER_TYPE,
                SCHEDULED_FOLDER_TYPE,
            ],
            [0, 1, 2, 3, 4, 5, 6, 8, 9, 10]
        );
    }
}
