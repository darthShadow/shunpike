package io.github.darthshadow.shunpike.device

import android.os.ParcelFileDescriptor
import java.io.FileDescriptor
import org.robolectric.annotation.Implementation
import org.robolectric.annotation.Implements

/**
 * Stands in for `ParcelFileDescriptor.fromFd`, whose native duplicate Robolectric does not run: on the oldest API level
 * the call gets no descriptor and throws. The observer only hands the duplicate to `Network.bindSocket` and closes it, so
 * a new, empty descriptor serves.
 */
@Implements(ParcelFileDescriptor::class)
class DuplicatingDescriptor {
    companion object {
        @JvmStatic
        @Implementation
        fun fromFd(fd: Int): ParcelFileDescriptor = ParcelFileDescriptor(FileDescriptor())
    }
}
