import Foundation
import NetworkExtension

// Entry point of the system extension process.
autoreleasepool {
    NEProvider.startSystemExtensionMode()
}
dispatchMain()
