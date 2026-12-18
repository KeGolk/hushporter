import AppKit
import SwiftUI

/// A value field whose eye shows what was typed without giving it to the accessibility tree (P23 finding 2: a
/// TextField's AXValue and AXSelectedText are readable by any process with Accessibility permission, measured
/// 2026-11-10 with `hushporter a11y-dump`). Typing always goes into a SecureField; with the eye on, its bullets are
/// drawn clear and the text is drawn over them by an AppKit label (the same text drawing as the field, so it looks
/// the same) that is not an accessibility element.
struct RevealField: View {
    let placeholder: String
    @Binding var text: String
    let reveal: Bool
    let label: String
    /// The font the field draws in, for the label drawn over it.
    var font: NSFont = .monospacedSystemFont(ofSize: 13, weight: .regular)
    /// RT-13 (2): how long the eye keeps typed text drawn in the clear, the same 30 s a shown value gets.
    static let showFor: TimeInterval = 30
    @State private var expired = false

    private var clear: Bool { reveal && !expired }

    var body: some View {
        SecureField(placeholder, text: $text)
            .foregroundStyle(clear && !text.isEmpty ? Color.clear : Color.primary)
            .overlay(alignment: .leading) {
                if clear { HiddenLabel(text: text, font: font).allowsHitTesting(false).accessibilityHidden(true) }
            }
            .task(id: reveal) {
                expired = false
                guard reveal else { return }
                try? await Task.sleep(for: .seconds(Self.showFor))
                if !Task.isCancelled { expired = true }
            }
            .accessibilityLabel(label)
            .accessibilityHint(clear ? "What you typed is shown on screen only" : "")
    }
}

/// Text drawn by NSTextField's label, kept out of the accessibility tree.
private struct HiddenLabel: NSViewRepresentable {
    let text: String
    let font: NSFont

    func makeNSView(context: Context) -> NSTextField {
        let f = NSTextField(labelWithString: "")
        f.lineBreakMode = .byTruncatingHead
        f.maximumNumberOfLines = 1
        f.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        f.setAccessibilityElement(false)
        f.cell?.setAccessibilityElement(false)
        return f
    }

    static func dismantleNSView(_ f: NSTextField, coordinator: ()) { f.stringValue = "" }

    func updateNSView(_ f: NSTextField, context: Context) {
        f.stringValue = text
        f.font = font
        f.textColor = .textColor
    }
}
