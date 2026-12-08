package com.spookymallard.wblk.provider

import android.content.Context
import android.database.Cursor
import android.database.MatrixCursor
import android.os.CancellationSignal
import android.os.Handler
import android.os.HandlerThread
import android.os.ParcelFileDescriptor
import android.os.ProxyFileDescriptorCallback
import android.os.storage.StorageManager
import android.provider.DocumentsContract
import android.provider.DocumentsContract.Document
import android.provider.DocumentsContract.Root
import android.provider.DocumentsProvider
import android.system.ErrnoException
import android.system.OsConstants
import android.webkit.MimeTypeMap
import com.spookymallard.wblk.R
import com.spookymallard.wblk.nativecore.FsEntryInfo
import com.spookymallard.wblk.nativecore.WblkNative
import java.io.FileNotFoundException

/**
 * Exposes mounted encrypted WBLK drives directly inside Android's system Files / My Files
 * sidebar and every app's Storage Access Framework (SAF) file picker without root or Termux.
 */
class WblkDocumentsProvider : DocumentsProvider() {

    companion object {
        const val AUTHORITY = "com.spookymallard.wblk.documents"

        private val DEFAULT_ROOT_PROJECTION = arrayOf(
            Root.COLUMN_ROOT_ID,
            Root.COLUMN_MIME_TYPES,
            Root.COLUMN_FLAGS,
            Root.COLUMN_ICON,
            Root.COLUMN_TITLE,
            Root.COLUMN_SUMMARY,
            Root.COLUMN_DOCUMENT_ID,
            Root.COLUMN_AVAILABLE_BYTES,
        )

        private val DEFAULT_DOCUMENT_PROJECTION = arrayOf(
            Document.COLUMN_DOCUMENT_ID,
            Document.COLUMN_MIME_TYPE,
            Document.COLUMN_DISPLAY_NAME,
            Document.COLUMN_LAST_MODIFIED,
            Document.COLUMN_FLAGS,
            Document.COLUMN_SIZE,
        )

        fun notifyRootsChanged(context: Context) {
            context.contentResolver.notifyChange(DocumentsContract.buildRootsUri(AUTHORITY), null)
        }
    }

    private lateinit var ioThread: HandlerThread
    private lateinit var ioHandler: Handler

    override fun onCreate(): Boolean {
        ioThread = HandlerThread("WblkSafIO").apply { start() }
        ioHandler = Handler(ioThread.looper)
        return true
    }

    override fun queryRoots(projection: Array<out String>?): Cursor {
        val result = MatrixCursor(projection ?: DEFAULT_ROOT_PROJECTION)
        val mounted = WblkNative.mountedDrives()
        for (drv in mounted) {
            val row = result.newRow()
            val gib = drv.totalBytes.toDouble() / (1024.0 * 1024.0 * 1024.0)
            row.add(Root.COLUMN_ROOT_ID, "drive-${drv.driveId}")
            row.add(Root.COLUMN_MIME_TYPES, "*/*")
            row.add(Root.COLUMN_FLAGS, Root.FLAG_SUPPORTS_IS_CHILD)
            row.add(Root.COLUMN_ICON, R.drawable.ic_wblk_drive)
            row.add(Root.COLUMN_TITLE, drv.label)
            row.add(Root.COLUMN_SUMMARY, String.format("%.2f GiB • WBLK %s", gib, drv.fsType))
            row.add(Root.COLUMN_DOCUMENT_ID, drv.rootDocId)
            row.add(Root.COLUMN_AVAILABLE_BYTES, drv.totalBytes)
        }
        return result
    }

    override fun queryDocument(documentId: String, projection: Array<out String>?): Cursor {
        val driveId = parseDriveId(documentId)
            ?: throw FileNotFoundException("Invalid documentId: $documentId")
        val entry = WblkNative.statEntry(driveId, documentId)
            ?: throw FileNotFoundException("Document not found: $documentId")

        val result = MatrixCursor(projection ?: DEFAULT_DOCUMENT_PROJECTION)
        appendEntry(result, entry)
        return result
    }

    override fun queryChildDocuments(
        parentDocumentId: String,
        projection: Array<out String>?,
        sortOrder: String?,
    ): Cursor {
        val driveId = parseDriveId(parentDocumentId)
            ?: throw FileNotFoundException("Invalid parentDocumentId: $parentDocumentId")
        val entries = WblkNative.listDir(driveId, parentDocumentId)
        val result = MatrixCursor(projection ?: DEFAULT_DOCUMENT_PROJECTION)
        for (entry in entries) {
            appendEntry(result, entry)
        }
        return result
    }

    override fun isChildDocument(parentDocumentId: String, documentId: String): Boolean {
        val pDrive = parseDriveId(parentDocumentId) ?: return false
        val cDrive = parseDriveId(documentId) ?: return false
        return pDrive == cDrive
    }

    override fun openDocument(
        documentId: String,
        mode: String,
        signal: CancellationSignal?,
    ): ParcelFileDescriptor {
        if (mode.contains("w")) {
            throw FileNotFoundException("WBLK Android Files provider currently exposes read-only streaming")
        }
        val driveId = parseDriveId(documentId)
            ?: throw FileNotFoundException("Invalid documentId: $documentId")
        val entry = WblkNative.statEntry(driveId, documentId)
            ?: throw FileNotFoundException("Document not found: $documentId")
        if (entry.isDir) {
            throw FileNotFoundException("Cannot open directory: $documentId")
        }

        val storageManager = context!!.getSystemService(Context.STORAGE_SERVICE) as StorageManager
        return storageManager.openProxyFileDescriptor(
            ParcelFileDescriptor.MODE_READ_ONLY,
            object : ProxyFileDescriptorCallback() {
                override fun onGetSize(): Long = entry.size

                override fun onRead(offset: Long, size: Int, data: ByteArray): Int {
                    if (offset >= entry.size) return 0
                    val chunk = WblkNative.nativeReadFileChunk(driveId, documentId, offset, size)
                    if (chunk.isEmpty()) {
                        return if (offset < entry.size) {
                            throw ErrnoException("onRead", OsConstants.EIO)
                        } else {
                            0
                        }
                    }
                    val count = chunk.size.coerceAtMost(data.size)
                    System.arraycopy(chunk, 0, data, 0, count)
                    return count
                }

                override fun onRelease() {
                    // Nothing to close; stateless block reads go through cached WblkClient.
                }
            },
            ioHandler,
        )
    }

    private fun appendEntry(cursor: MatrixCursor, entry: FsEntryInfo) {
        val row = cursor.newRow()
        row.add(Document.COLUMN_DOCUMENT_ID, entry.docId)
        row.add(Document.COLUMN_MIME_TYPE, guessMime(entry))
        row.add(Document.COLUMN_DISPLAY_NAME, entry.name)
        row.add(Document.COLUMN_LAST_MODIFIED, entry.modifiedMs)
        row.add(Document.COLUMN_FLAGS, 0)
        row.add(Document.COLUMN_SIZE, entry.size)
    }

    private fun guessMime(entry: FsEntryInfo): String {
        if (entry.isDir) return Document.MIME_TYPE_DIR
        val ext = entry.name.substringAfterLast('.', "").lowercase()
        if (ext.isEmpty()) return "application/octet-stream"
        return MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext)
            ?: "application/octet-stream"
    }

    private fun parseDriveId(docId: String): Int? {
        // Format: d:<driveId>:...
        val parts = docId.split(':')
        if (parts.size < 3 || parts[0] != "d") return null
        return parts[1].toIntOrNull()
    }
}
