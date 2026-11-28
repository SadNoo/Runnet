import Foundation

struct TunnelError: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}
