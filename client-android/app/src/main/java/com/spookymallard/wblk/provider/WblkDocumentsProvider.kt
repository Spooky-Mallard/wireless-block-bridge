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
import java.util.concurrent.atomic.AtomicLong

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
            val isRw = drv.fileMode && drv.writable
            val flags = if (isRw) {
                Root.FLAG_SUPPORTS_IS_CHILD or Root.FLAG_SUPPORTS_CREATE
            } else {
                Root.FLAG_SUPPORTS_IS_CHILD
            }
            val availBytes = if (drv.fileMode) {
                val sf = WblkNative.statFs(drv.driveId)
                if (sf.ok) sf.availBytes else drv.totalBytes
            } else {
                drv.totalBytes
            }
            row.add(Root.COLUMN_ROOT_ID, "drive-${drv.driveId}")
            row.add(Root.COLUMN_MIME_TYPES, "*/*")
            row.add(Root.COLUMN_FLAGS, flags)
            row.add(Root.COLUMN_ICON, R.drawable.ic_wblk_drive)
            row.add(Root.COLUMN_TITLE, drv.label)
            row.add(
                Root.COLUMN_SUMMARY,
                String.format("%.2f GiB • WBLK %s (%s)", gib, drv.fsType, if (isRw) "RW" else "RO"),
            )
            row.add(Root.COLUMN_DOCUMENT_ID, drv.rootDocId)
            row.add(Root.COLUMN_AVAILABLE_BYTES, availBytes)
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

    override fun createDocument(
        parentDocumentId: String,
        mimeType: String,
        displayName: String,
    ): String {
        val driveId = parseDriveId(parentDocumentId)
            ?: throw FileNotFoundException("Invalid parentDocumentId: $parentDocumentId")
        val drv = WblkNative.mountedDrives().firstOrNull { it.driveId == driveId }
            ?: throw FileNotFoundException("Drive $driveId not mounted")
        if (!drv.fileMode || !drv.writable) {
            throw FileNotFoundException("Drive is read-only")
        }

        val isDir = mimeType == Document.MIME_TYPE_DIR
        val (stem, ext) = if (!isDir) {
            val dot = displayName.lastIndexOf('.')
            if (dot > 0) {
                displayName.substring(0, dot) to displayName.substring(dot)
            } else {
                displayName to ""
            }
        } else {
            displayName to ""
        }

        for (attempt in 0..99) {
            val candidate = if (attempt == 0) displayName else "$stem ($attempt)$ext"
            val res = if (isDir) {
                WblkNative.mkdir(driveId, parentDocumentId, candidate)
            } else {
                WblkNative.createFile(driveId, parentDocumentId, candidate)
            }
            if (res.ok && res.entry != null) {
                notifyChildren(parentDocumentId)
                return res.entry.docId
            }
            if (!res.alreadyExists) {
                throw FileNotFoundException(res.error ?: "Failed to create '$candidate'")
            }
        }
        throw FileNotFoundException("Could not find free name for '$displayName'")
    }

    override fun deleteDocument(documentId: String) {
        val driveId = parseDriveId(documentId)
            ?: throw FileNotFoundException("Invalid documentId: $documentId")
        val res = WblkNative.deleteEntry(driveId, documentId, recursive = true)
        if (!res.ok) {
            throw FileNotFoundException(res.error ?: "Failed to delete $documentId")
        }
        notifyParentOf(driveId, documentId)
    }

    override fun removeDocument(documentId: String, parentDocumentId: String) {
        val driveId = parseDriveId(documentId)
            ?: throw FileNotFoundException("Invalid documentId: $documentId")
        val res = WblkNative.deleteEntry(driveId, documentId, recursive = true)
        if (!res.ok) {
            throw FileNotFoundException(res.error ?: "Failed to remove $documentId")
        }
        notifyChildren(parentDocumentId)
    }

    override fun renameDocument(documentId: String, displayName: String): String {
        val driveId = parseDriveId(documentId)
            ?: throw FileNotFoundException("Invalid documentId: $documentId")
        val res = WblkNative.renameEntry(driveId, documentId, displayName)
        if (!res.ok || res.entry == null) {
            throw FileNotFoundException(res.error ?: "Failed to rename $documentId")
        }
        notifyParentOf(driveId, documentId)
        return res.entry.docId
    }

    override fun openDocument(
        documentId: String,
        mode: String,
        signal: CancellationSignal?,
    ): ParcelFileDescriptor {
        val driveId = parseDriveId(documentId)
            ?: throw FileNotFoundException("Invalid documentId: $documentId")
        val drv = WblkNative.mountedDrives().firstOrNull { it.driveId == driveId }
            ?: throw FileNotFoundException("Drive $driveId not mounted")
        val wantWrite = mode.contains("w")
        val wantTruncate = mode.contains("t")
        val wantRead = mode.contains("r") || !wantWrite

        if (wantWrite && (!drv.fileMode || !drv.writable)) {
            throw FileNotFoundException("Drive is read-only (not mounted in RW file mode)")
        }

        val entry = WblkNative.statEntry(driveId, documentId)
            ?: throw FileNotFoundException("Document not found: $documentId")
        if (entry.isDir) {
            throw FileNotFoundException("Cannot open directory: $documentId")
        }

        val pfdMode = when {
            wantRead && wantWrite -> ParcelFileDescriptor.MODE_READ_WRITE
            wantWrite -> ParcelFileDescriptor.MODE_WRITE_ONLY
            else -> ParcelFileDescriptor.MODE_READ_ONLY
        }

        val storageManager = context!!.getSystemService(Context.STORAGE_SERVICE) as StorageManager

        if (drv.fileMode) {
            val opened = WblkNative.openFile(
                driveId = driveId,
                docId = documentId,
                read = wantRead,
                write = wantWrite,
                create = false,
                truncate = wantTruncate,
            )
            if (!opened.ok || opened.handleId == 0) {
                throw FileNotFoundException(opened.error ?: "Failed to open $documentId")
            }
            val handleId = opened.handleId
            val currentSize = AtomicLong(opened.size)

            return storageManager.openProxyFileDescriptor(
                pfdMode,
                object : ProxyFileDescriptorCallback() {
                    override fun onGetSize(): Long = currentSize.get()

                    override fun onRead(offset: Long, size: Int, data: ByteArray): Int {
                        if (!wantRead) {
                            throw ErrnoException("onRead", OsConstants.EBADF)
                        }
                        if (offset >= currentSize.get()) return 0
                        val want = size.coerceAtMost(data.size)
                        val chunk = WblkNative.readHandle(driveId, handleId, offset, want)
                        if (chunk.isEmpty()) {
                            return 0
                        }
                        val count = chunk.size.coerceAtMost(data.size)
                        System.arraycopy(chunk, 0, data, 0, count)
                        return count
                    }

                    override fun onWrite(offset: Long, size: Int, data: ByteArray): Int {
                        if (!wantWrite) {
                            throw ErrnoException("onWrite", OsConstants.EBADF)
                        }
                        val count = size.coerceAtMost(data.size)
                        val written = WblkNative.writeHandle(driveId, handleId, offset, data, count)
                        if (written < 0) {
                            throw ErrnoException("onWrite", OsConstants.EIO)
                        }
                        val endOff = offset + written
                        currentSize.updateAndGet { prev -> if (endOff > prev) endOff else prev }
                        return written
                    }

                    override fun onFsync() {
                        if (wantWrite && !WblkNative.fsyncHandle(driveId, handleId)) {
                            throw ErrnoException("onFsync", OsConstants.EIO)
                        }
                    }

                    override fun onRelease() {
                        WblkNative.closeFile(driveId, handleId)
                        if (wantWrite) {
                            notifyParentOf(driveId, documentId)
                        }
                    }
                },
                ioHandler,
            )
        }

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
        val flags = if (entry.writable) {
            if (entry.isDir) {
                Document.FLAG_DIR_SUPPORTS_CREATE or
                    Document.FLAG_SUPPORTS_DELETE or
                    Document.FLAG_SUPPORTS_RENAME
            } else {
                Document.FLAG_SUPPORTS_WRITE or
                    Document.FLAG_SUPPORTS_DELETE or
                    Document.FLAG_SUPPORTS_RENAME
            }
        } else {
            0
        }
        val row = cursor.newRow()
        row.add(Document.COLUMN_DOCUMENT_ID, entry.docId)
        row.add(Document.COLUMN_MIME_TYPE, guessMime(entry))
        row.add(Document.COLUMN_DISPLAY_NAME, entry.name)
        row.add(Document.COLUMN_LAST_MODIFIED, entry.modifiedMs)
        row.add(Document.COLUMN_FLAGS, flags)
        row.add(Document.COLUMN_SIZE, entry.size)
    }

    private fun notifyChildren(parentDocId: String) {
        context?.contentResolver?.notifyChange(
            DocumentsContract.buildChildDocumentsUri(AUTHORITY, parentDocId),
            null,
        )
    }

    private fun notifyParentOf(driveId: Int, docId: String) {
        val prefix = "d:$driveId:p:"
        val parentDocId = if (docId.startsWith(prefix)) {
            val rel = docId.removePrefix(prefix)
            val slash = rel.lastIndexOf('/')
            if (slash > 0) "$prefix${rel.substring(0, slash)}" else "d:$driveId:root"
        } else {
            "d:$driveId:root"
        }
        notifyChildren(parentDocId)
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
