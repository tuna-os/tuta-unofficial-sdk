package org.tunaos.tuta

import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonDecoder
import kotlinx.serialization.json.JsonEncoder
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonPrimitive
import kotlin.io.encoding.Base64

// The protocol's result objects (README, "The helper protocol"), decoded
// leniently: a field or enum value a newer native library adds is ignored or
// falls back, rather than failing the call.
internal val TutaJson = Json {
    ignoreUnknownKeys = true
    coerceInputValues = true
}

/** What a system folder is for; custom folders are [OTHER]. */
@Serializable
enum class FolderRole {
    @SerialName("inbox") INBOX,
    @SerialName("sent") SENT,
    @SerialName("trash") TRASH,
    @SerialName("archive") ARCHIVE,

    /** Spam. */
    @SerialName("junk") JUNK,
    @SerialName("drafts") DRAFTS,
    @SerialName("other") OTHER,
}

/** One folder of the tree. Ids are compound `list/element` ids. */
@Serializable
data class Folder(
    val id: String,
    val role: FolderRole = FolderRole.OTHER,
    /** Its name, or the role's English name for an unnamed system folder. */
    val label: String,
    /** The parent folder's id; null at the top level (`""` on the wire). */
    @Serializable(with = EmptyAsNull::class)
    val parent: String? = null,
)

/** A label: a mail set beside the folders, colour `#rrggbb` (or empty). */
@Serializable
data class Label(val id: String, val name: String, val color: String)

/** A name and an address. */
@Serializable
data class Address(val name: String, val address: String)

/**
 * A mail's header as listed and as read. [messageId] is the mail's own
 * Message-ID, bare, or null for a draft; [replyType] is Tuta's replied or
 * forwarded mark (0 none, 1 replied, 2 forwarded, 3 both).
 *
 * [sender] is what the mail claims; three fields say how far Tuta could
 * confirm it (README, "Sender checks"). [authStatus] is the server's check
 * of mail from outside Tuta: 0 authenticated, 1 hard fail, 2 soft fail, 3
 * invalid From, 4 missing From; null in a listing for mail that keeps it
 * with its body. [encryptionAuthStatus] is the check of who encrypted an
 * end-to-end mail: 0 RSA, 1 TutaCrypt confirmed, 2 TutaCrypt with a key that
 * is not the sender's, 3 password-protected, 4 own sent mail, 5 RSA although
 * TutaCrypt keys exist. [envelopeSender] is SMTP's envelope sender when it
 * differs from [sender].
 */
@Serializable
data class MailHeader(
    val id: String,
    val subject: String,
    @SerialName("date_ms") val dateMs: Long,
    val sender: Address,
    val recipient: Address? = null,
    @SerialName("is_unread") val isUnread: Boolean,
    val confidential: Boolean,
    /** The conversation entry's list id: one per conversation. */
    val conversation: String,
    @SerialName("message_id") val messageId: String? = null,
    @SerialName("has_attachments") val hasAttachments: Boolean,
    @SerialName("reply_type") val replyType: Int = 0,
    @SerialName("auth_status") val authStatus: Int? = null,
    @SerialName("encryption_auth_status") val encryptionAuthStatus: Int? = null,
    @SerialName("envelope_sender") val envelopeSender: String? = null,
    /** In the draft state with a draft body. */
    @SerialName("is_draft") val isDraft: Boolean = false,
    @SerialName("is_scheduled") val isScheduled: Boolean = false,
)

/** A listed mail: its header and the ids of the labels it carries. */
@Serializable(with = ListedMailSerializer::class)
data class ListedMail(val header: MailHeader, val labels: List<String>)

/**
 * One [TutaClient.sync] page: the folder tree, the labels, a page of the
 * selected [folder] newest first, how many mails it holds ([exists]) and,
 * on the first page only, every id it holds ([allIds], authoritative: a
 * cache may prune what it does not list).
 */
@Serializable
data class SyncPage(
    val folders: List<Folder>,
    val labels: List<Label>,
    val messages: List<ListedMail>,
    val folder: String,
    val exists: Long,
    @SerialName("all_ids") val allIds: List<String>? = null,
    val offset: Long,
)

/** A [TutaClient.search] match: the mail as [TutaClient.sync] lists it, and the [folder] it was found in. */
@Serializable(with = SearchHitSerializer::class)
data class SearchHit(val mail: ListedMail, val folder: String)

/**
 * One [TutaClient.search] call: its [messages], how many mails it examined
 * ([scanned]), and the cursor to go on from ([nextCursor], null once the
 * search is complete). A page may hold no match and still have a cursor.
 */
@Serializable
data class SearchPage(
    val messages: List<SearchHit>,
    @SerialName("next_cursor") val nextCursor: String? = null,
    val scanned: Long,
)

/** A decrypted attachment. */
@Serializable
data class Attachment(
    val name: String,
    @SerialName("mime_type") val mimeType: String? = null,
    val cid: String? = null,
    /** The bytes, standard base64 (see [bytes]). */
    val data: String,
) {
    /** The decoded bytes. */
    fun bytes(): ByteArray = Base64.decode(data)

    override fun toString(): String = "Attachment(name=$name, mimeType=$mimeType, cid=$cid, base64Length=${data.length})"
}

/**
 * A decrypted message: its [header], the HTML body, the original header
 * block (empty for mail between Tuta accounts), recipients and attachments.
 */
@Serializable
data class Message(
    val header: MailHeader,
    val html: String,
    val headers: String,
    val to: List<Address>,
    val cc: List<Address>,
    val bcc: List<Address> = emptyList(),
    @SerialName("reply_to") val replyTo: List<Address>,
    val attachments: List<Attachment>,
)

/**
 * What became of one id of a batch: [code] is null when applied,
 * `not_attempted` when an earlier batch failed, else the failure's code.
 */
@Serializable
data class IdOutcome(val id: String, val code: String? = null) {
    val isApplied: Boolean get() = code == null
    val isAttempted: Boolean get() = code != NOT_ATTEMPTED

    /** The failure, if this id's batch failed. */
    val error: TutaException? get() = code?.takeIf { it != NOT_ATTEMPTED }?.let(TutaException::of)
}

/**
 * A moved id's outcome: [newId] (a Tuta mail keeps its id) and [source], the
 * folder it left -- what to move it back to for an undo. Both null when the
 * server did not move it (it was already there).
 */
@Serializable
data class MoveOutcome(
    val id: String,
    val code: String? = null,
    @SerialName("new_id") val newId: String? = null,
    val source: String? = null,
) {
    val isApplied: Boolean get() = code == null
    val error: TutaException? get() = code?.takeIf { it != NOT_ATTEMPTED }?.let(TutaException::of)
}

internal const val NOT_ATTEMPTED = "not_attempted"

/** A search hit is a listed mail's fields plus `folder`, flattened. */
internal object SearchHitSerializer : KSerializer<SearchHit> {
    override val descriptor: SerialDescriptor = JsonObject.serializer().descriptor

    override fun deserialize(decoder: Decoder): SearchHit {
        val json = (decoder as JsonDecoder).json
        val fields = decoder.decodeJsonElement() as JsonObject
        val folder = fields["folder"]?.jsonPrimitive?.content ?: throw IllegalArgumentException("no folder")
        return SearchHit(json.decodeFromJsonElement(ListedMailSerializer, fields), folder)
    }

    override fun serialize(encoder: Encoder, value: SearchHit) {
        val json = (encoder as JsonEncoder).json
        val mail = json.encodeToJsonElement(ListedMailSerializer, value.mail) as JsonObject
        encoder.encodeJsonElement(
            buildJsonObject {
                mail.forEach { (key, element) -> put(key, element) }
                put("folder", JsonPrimitive(value.folder))
            },
        )
    }
}

/** What [TutaClient.deleteFolder] did. */
@Serializable
enum class FolderDeletion {
    /** Deleted for good, with its mail. */
    @SerialName("deleted") DELETED,

    /** Moved under Trash with its mail. */
    @SerialName("trashed") TRASHED,
}

/** The key-exchange protocol of a Tuta recipient's key. */
@Serializable
enum class KeyProtocol {
    @SerialName("tuta_crypt") TUTA_CRYPT,
    @SerialName("rsa") RSA,
}

/**
 * A Tuta recipient's key as a confidential send used it: never key bytes,
 * its version and the hex SHA-256 [fingerprint] for pinning.
 */
@Serializable
data class RecipientReport(
    val address: String,
    @SerialName("key_version") val keyVersion: Long,
    val protocol: KeyProtocol,
    val fingerprint: String,
)

/**
 * A sent mail (README, "Delivery" and "Send outcomes"). The ids are null
 * when the server accepted the send but its reply was lost; the delivery
 * fields are null when the run overran after the submit.
 */
@Serializable
data class SendOutcome(
    @SerialName("message_id") val messageId: String? = null,
    @SerialName("sent_date_ms") val sentDateMs: Long? = null,
    @SerialName("sent_mail") val sentMail: String? = null,
    @SerialName("internal_recipients") val internalRecipients: Int? = null,
    @SerialName("external_recipients") val externalRecipients: Int? = null,
    /** Whether it went out end-to-end encrypted. */
    val confidential: Boolean? = null,
    val recipients: List<RecipientReport>? = null,
    /** The recipients outside Tuta that got it password-protected. */
    @SerialName("secure_external") val secureExternal: List<String>? = null,
    @SerialName("contacts_saved") val contactsSaved: Boolean? = null,
    /** For a reply or forward: whether the parent ended up marked. */
    @SerialName("parent_marked") val parentMarked: Boolean? = null,
)

/**
 * A recipient's contact password: [external] is true outside Tuta, false on
 * Tuta, null when the lookup failed; [password] is the one its contact keeps.
 */
@Serializable
data class ContactPassword(
    val address: String,
    val external: Boolean? = null,
    val password: String? = null,
) {
    override fun toString(): String =
        "ContactPassword(address=$address, external=$external, password=${if (password == null) "null" else "<redacted>"})"
}

/**
 * One contact (README, "Contacts"). Tuta does not sign contacts, keeps no
 * unencrypted name and no time of change, so the helper's `signature`,
 * `server_name` and `modified_ms` are always null and left out here.
 */
@Serializable
data class Contact(
    val id: String,
    val uid: String,
    /** One vCard 4.0; null when nothing of the contact can be read. */
    val vcard: String? = null,
    /** Why (a part of) [vcard] is missing: `decryption_failed`, `content_invalid`, `contact_too_large`. */
    val code: String? = null,
) {
    override fun toString(): String = "Contact(id=$id, code=$code)"
}

/** What changed in the address book or a calendar; [T] is the listing's row. */
@Serializable
data class Changes<T>(
    /** The log cannot tell what changed: list again. */
    val refresh: Boolean,
    /** The log goes on: call again from the reply's event id. */
    val more: Boolean,
    val deleted: List<String>,
    val updated: List<T>,
)

/** A part of the address book, or with [changes] what changed. */
@Serializable
data class ContactsPage(
    val contacts: List<Contact>,
    /** Pass as `cursor` for the next part; null at the end. */
    @SerialName("next_cursor") val nextCursor: String? = null,
    /** Pass as `since` next time; null on later parts, where the first part's stays the one to keep. */
    @SerialName("event_id") val eventId: String? = null,
    val changes: Changes<Contact>? = null,
)

/** Where a calendar's events come from. */
@Serializable
enum class CalendarKind {
    @SerialName("personal") PERSONAL,

    /** A copy of a calendar elsewhere. */
    @SerialName("subscription") SUBSCRIPTION,
}

@Serializable
data class Calendar(
    val id: String,
    /** Empty for a calendar nobody named. */
    val name: String,
    /** `#rrggbb`. */
    val color: String,
    val kind: CalendarKind = CalendarKind.PERSONAL,
    /** The owner's address when the account owns it, else null. */
    val owner: String? = null,
    /** Whether Tuta's apps let this account change events; this library does not write them. */
    @SerialName("can_write") val canWrite: Boolean = false,
    /** Whether the account's keys open it. */
    @SerialName("is_available") val isAvailable: Boolean = false,
)

/** One event, one series, or one changed occurrence of a series (README, "Calendars"). */
@Serializable
data class CalendarEvent(
    val id: String,
    /** The same for a series and its changed occurrences; null when the event cannot be read. */
    val uid: String? = null,
    /** For a changed occurrence, the original start it replaces, in epoch milliseconds. */
    @SerialName("recurrence_ms") val recurrenceMs: Long? = null,
    /** One VCALENDAR with one VEVENT; null when the event cannot be read. */
    val ical: String? = null,
    /** Why (a part of) [ical] is missing: `decryption_failed`, `content_invalid`, `event_too_large`. */
    val code: String? = null,
) {
    override fun toString(): String = "CalendarEvent(id=$id, code=$code)"
}

/** A part of a calendar's events, or with [changes] what changed. */
@Serializable
data class CalendarEventsPage(
    val calendar: String,
    val events: List<CalendarEvent>,
    @SerialName("next_cursor") val nextCursor: String? = null,
    /** Pass as `since` for this calendar next time; null on later parts. */
    @SerialName("event_id") val eventId: String? = null,
    val changes: Changes<CalendarEvent>? = null,
)

/** `""` on the wire for "none". */
internal object EmptyAsNull : KSerializer<String?> {
    override val descriptor: SerialDescriptor =
        PrimitiveSerialDescriptor("org.tunaos.tuta.EmptyAsNull", PrimitiveKind.STRING)

    override fun deserialize(decoder: Decoder): String? = decoder.decodeString().ifEmpty { null }

    override fun serialize(encoder: Encoder, value: String?) = encoder.encodeString(value.orEmpty())
}

/** A listed mail is its header's fields plus `labels`, flattened. */
internal object ListedMailSerializer : KSerializer<ListedMail> {
    override val descriptor: SerialDescriptor = JsonObject.serializer().descriptor

    override fun deserialize(decoder: Decoder): ListedMail {
        val json = (decoder as JsonDecoder).json
        val fields = decoder.decodeJsonElement() as JsonObject
        val labels = fields["labels"]?.jsonArray?.map { it.jsonPrimitive.content }.orEmpty()
        return ListedMail(json.decodeFromJsonElement(MailHeader.serializer(), fields), labels)
    }

    override fun serialize(encoder: Encoder, value: ListedMail) {
        val json = (encoder as JsonEncoder).json
        val header = json.encodeToJsonElement(MailHeader.serializer(), value.header) as JsonObject
        encoder.encodeJsonElement(
            buildJsonObject {
                header.forEach { (key, element) -> put(key, element) }
                put("labels", JsonArray(value.labels.map(::JsonPrimitive)))
            },
        )
    }
}
