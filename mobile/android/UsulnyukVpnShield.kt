// Android Kotlin Bridge for Usulnyuk (`libusn_mobile.so` compiled via `cargo ndk`)
// Provides zero-server local DNS C2/Phishing shield (VpnService) + APK static YARA scanner.
package xyz.usulnyuk.mobile

import android.net.VpnService

object UsulnyukNative {
    init {
        System.loadLibrary("usn_mobile")
    }
    external fun checkDomainBlocked(domain: String): Boolean
    external fun scanBytesJson(payload: ByteArray): String
    external fun scrubPiiStrict(text: String): String
}

class UsulnyukVpnShield : VpnService() {
    fun shouldDropDnsQuery(hostname: String): Boolean {
        return UsulnyukNative.checkDomainBlocked(hostname)
    }
}
