import Foundation

/// A country / region guessed from a node name ("香港 01", "HK-02",
/// "🇯🇵 Tokyo"), for flags and the region chips.
struct Region: Hashable, Identifiable {
    let code: String
    let flag: String
    let zh: String
    /// Lowercased words that mark the region, besides `code` and `zh`.
    let words: [String]

    var id: String { code }

    /// "🇭🇰 香港" in Chinese, "🇭🇰 HK" otherwise.
    var label: String { "\(flag) \(Region.chinese ? zh : code)" }

    static let chinese = Bundle.main.preferredLocalizations.first?.hasPrefix("zh") ?? false

    static let all: [Region] = [
        .init(code: "HK", flag: "🇭🇰", zh: "香港", words: ["hong kong", "hongkong"]),
        .init(code: "TW", flag: "🇹🇼", zh: "台湾", words: ["taiwan", "台灣", "台北", "taipei"]),
        .init(code: "JP", flag: "🇯🇵", zh: "日本", words: ["japan", "tokyo", "osaka", "东京", "東京", "大阪"]),
        .init(code: "SG", flag: "🇸🇬", zh: "新加坡", words: ["singapore", "狮城"]),
        .init(code: "US", flag: "🇺🇸", zh: "美国", words: ["united states", "america", "los angeles", "san jose",
                                                       "seattle", "new york", "美國", "洛杉矶", "圣何塞"]),
        .init(code: "KR", flag: "🇰🇷", zh: "韩国", words: ["korea", "seoul", "韓國", "首尔"]),
        .init(code: "GB", flag: "🇬🇧", zh: "英国", words: ["united kingdom", "london", "英國", "伦敦", "uk"]),
        .init(code: "DE", flag: "🇩🇪", zh: "德国", words: ["germany", "frankfurt", "德國", "法兰克福"]),
        .init(code: "FR", flag: "🇫🇷", zh: "法国", words: ["france", "paris", "法國", "巴黎"]),
        .init(code: "NL", flag: "🇳🇱", zh: "荷兰", words: ["netherlands", "amsterdam", "荷蘭"]),
        .init(code: "CA", flag: "🇨🇦", zh: "加拿大", words: ["canada", "toronto"]),
        .init(code: "AU", flag: "🇦🇺", zh: "澳洲", words: ["australia", "sydney", "澳大利亚"]),
        .init(code: "IN", flag: "🇮🇳", zh: "印度", words: ["india", "mumbai"]),
        .init(code: "TR", flag: "🇹🇷", zh: "土耳其", words: ["turkey", "istanbul"]),
        .init(code: "RU", flag: "🇷🇺", zh: "俄罗斯", words: ["russia", "moscow"]),
        .init(code: "MY", flag: "🇲🇾", zh: "马来西亚", words: ["malaysia"]),
        .init(code: "TH", flag: "🇹🇭", zh: "泰国", words: ["thailand", "bangkok"]),
        .init(code: "VN", flag: "🇻🇳", zh: "越南", words: ["vietnam"]),
        .init(code: "PH", flag: "🇵🇭", zh: "菲律宾", words: ["philippines"]),
        .init(code: "AR", flag: "🇦🇷", zh: "阿根廷", words: ["argentina"]),
        .init(code: "BR", flag: "🇧🇷", zh: "巴西", words: ["brazil"]),
    ]

    static func of(_ name: String) -> Region? {
        // A flag already in the name wins.
        if let r = all.first(where: { name.contains($0.flag) }) { return r }
        let lower = name.lowercased()
        if let r = all.first(where: { r in lower.contains(r.zh) || r.words.contains { ($0.count > 2 || !$0.allSatisfy(\.isASCII)) && lower.contains($0) } }) {
            return r
        }
        // Two-letter codes and short words only as whole tokens: "hk-01", "HK02", "US 3".
        let tokens = lower.split { !$0.isLetter }.map { String($0) }
        return all.first { r in tokens.contains { $0 == r.code.lowercased() || (r.words.contains($0) && $0.count <= 2) } }
    }

    /// The name with its flag in front ("🇭🇰 香港 01"), unless it has one.
    static func display(_ name: String) -> String {
        guard let r = of(name), !name.contains(r.flag) else { return name }
        return "\(r.flag) \(name)"
    }
}
