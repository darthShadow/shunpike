package io.github.darthshadow.shunpike.device

import android.util.AtomicFile
import java.io.File
import java.io.FileDescriptor
import java.io.FileOutputStream
import java.io.IOException
import org.robolectric.annotation.Implementation
import org.robolectric.annotation.Implements
import org.robolectric.annotation.RealObject
import org.robolectric.util.reflector.Direct
import org.robolectric.util.reflector.ForType
import org.robolectric.util.reflector.Reflector.reflector

/** What goes wrong in one write: an I/O error that the writer sees, or the process dying, which nothing handles. */
internal enum class Fault { NONE, CREATE_FAILS, DIES_CREATING, WRITE_FAILS, DIES_WRITING, DIES_BEFORE_COMMIT }

/** The process died. An [Error], so that no handler for I/O or Keystore exceptions runs. */
internal class Crash : Error("the process died")

/**
 * Android's own AtomicFile, with [fault] put into its next write. Every call still runs the real code; only the stream
 * that [startWrite] returns can fail.
 */
@Implements(AtomicFile::class)
internal open class FaultingAtomicFile {
    @RealObject private lateinit var atomic: AtomicFile

    @Implementation
    protected fun startWrite(): FileOutputStream {
        val real = reflector(RealAtomicFile::class.java, atomic).startWrite()
        opened = real
        val now = fault
        fault = Fault.NONE
        return when (now) {
            Fault.NONE -> real
            Fault.CREATE_FAILS -> {
                undoCreate(real)
                throw IOException("injected: the new file cannot be made")
            }
            Fault.DIES_CREATING -> {
                undoCreate(real)
                throw Crash()
            }
            else -> Faulting(real.fd, now)
        }
    }

    // What a failed or interrupted open leaves behind. AtomicFile writes a ".new" file beside the file from Android 11;
    // before that it moves the file to ".bak" and then makes the file anew.
    private fun undoCreate(stream: FileOutputStream) {
        stream.close()
        val base = atomic.baseFile
        val beside = File("${base.path}.new")
        check(if (beside.exists()) beside.delete() else base.delete())
    }

    private class Faulting(fd: FileDescriptor, private val fault: Fault) : FileOutputStream(fd) {
        override fun write(b: ByteArray) = write(b, 0, b.size)

        override fun write(b: ByteArray, off: Int, len: Int) {
            super.write(b, off, if (fault == Fault.DIES_BEFORE_COMMIT) len else len / 2)
            if (fault == Fault.WRITE_FAILS) throw IOException("injected: the write fails")
            throw Crash()
        }
    }

    companion object {
        var fault = Fault.NONE

        /** The real stream of the last write. A dead process leaves it open, so the test closes it. */
        var opened: FileOutputStream? = null
    }
}

@ForType(AtomicFile::class)
internal interface RealAtomicFile {
    @Direct
    fun startWrite(): FileOutputStream
}
