// iOS Swift Bridge for Usulnyuk (`libusn_mobile.a` XCFramework)
// Runs on-device DNS C2/Phishing shield inside `NEDNSProxyProvider` (Apple Sandbox compliant).
import Foundation
import NetworkExtension

@_silgen_name("usn_mobile_check_domain")
func usn_mobile_check_domain(_ domain: UnsafePointer<CChar>) -> Int32

final class UsulnyukDnsShield {
    static func isBlocked(domain: String) -> Bool {
        return domain.withCString { ptr in
            usn_mobile_check_domain(ptr) == 1
        }
    }
}
