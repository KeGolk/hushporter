import SwiftUI

// The approved look (2026-10-24 renders): icon tile, plain question title, grouped detail card, capsule buttons.

struct IconTile: View {
    var symbol = "lock.shield.fill"
    var colors: [Color] = [Color(red: 0.36, green: 0.52, blue: 1.0), Color(red: 0.20, green: 0.33, blue: 0.86)]
    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .fill(LinearGradient(colors: colors, startPoint: .top, endPoint: .bottom))
                .frame(width: 64, height: 64)
                .shadow(color: colors.last!.opacity(0.35), radius: 10, y: 4)
            Image(systemName: symbol).font(.system(size: 30, weight: .medium)).foregroundStyle(.white)
        }
        .accessibilityHidden(true)
    }
}

/// The Stand-in mark (brand A2 "Block", `brand/tools/brand.py`): two brackets holding a sealed bar, in a 100 x 100
/// box, y down. Every outline comes back ready to fill, so the panel tile, the menu bar and the app icon draw one shape.
enum BrandMark {
    /// Both brackets: spines at x 19 and 81, arms to 37 and 63, y 16 to 84, corner radius 4.5, stroke 11.
    static func brackets(stroke: CGFloat = 11, in t: CGAffineTransform = .identity) -> CGPath {
        let p = CGMutablePath()
        for (spine, arm) in [(19.0, 37.0), (81.0, 63.0)] {
            p.move(to: CGPoint(x: arm, y: 16))
            p.addArc(tangent1End: CGPoint(x: spine, y: 16), tangent2End: CGPoint(x: spine, y: 84), radius: 4.5)
            p.addArc(tangent1End: CGPoint(x: spine, y: 84), tangent2End: CGPoint(x: arm, y: 84), radius: 4.5)
            p.addLine(to: CGPoint(x: arm, y: 84))
        }
        var t = t
        let outline = p.copy(strokingWithWidth: stroke, lineCap: .round, lineJoin: .round, miterLimit: 10)
        return outline.copy(using: &t) ?? outline
    }

    /// The bar: sealed (filled, 36 x 18, radius 4) while locked; hollow (30 x 12, stroke 4) while unlocked.
    static func bar(open: Bool = false, in t: CGAffineTransform = .identity) -> CGPath {
        let shape = open
            ? CGPath(roundedRect: CGRect(x: 35, y: 44, width: 30, height: 12), cornerWidth: 1, cornerHeight: 1, transform: nil)
                .copy(strokingWithWidth: 4, lineCap: .butt, lineJoin: .miter, miterLimit: 10)
            : CGPath(roundedRect: CGRect(x: 32, y: 41, width: 36, height: 18), cornerWidth: 4, cornerHeight: 4, transform: nil)
        var t = t
        return shape.copy(using: &t) ?? shape
    }

    /// Maps the 100 box onto the square centered in `rect`.
    static func fit(_ rect: CGRect) -> CGAffineTransform {
        let s = min(rect.width, rect.height) / 100
        return CGAffineTransform(translationX: rect.midX - 50 * s, y: rect.midY - 50 * s).scaledBy(x: s, y: s)
    }

    /// Black template image for the menu bar, 18 pt. Stroke 9, lighter than the brand files' 11, to sit with SF Symbols (Ivan, 2026-10-28).
    static func menuBarImage(open: Bool, stroke: CGFloat = 9, description: String) -> NSImage {
        let img = NSImage(size: NSSize(width: 18, height: 18), flipped: true) { r in
            guard let ctx = NSGraphicsContext.current?.cgContext else { return false }
            let t = fit(r)
            ctx.setFillColor(NSColor.black.cgColor)
            ctx.addPath(brackets(stroke: stroke, in: t)); ctx.addPath(bar(open: open, in: t)); ctx.fillPath()
            return true
        }
        img.isTemplate = true
        img.accessibilityDescription = description
        return img
    }

    /// The Dock and app switcher icon while the vault window is open: an 824 tile on the 1024 grid, as `icns-1024.svg`.
    /// The binary has no bundle, so the icon is drawn here instead of read from an .icns.
    /// Drawn once: the Dock icon is set again every time the vault window opens.
    @MainActor static let dockIcon: NSImage? = appIcon()

    @MainActor static func appIcon() -> NSImage? {
        let r = ImageRenderer(content: BrandTile(size: 824, corner: 0.224, shadow: false)
            .shadow(color: .black.opacity(0.3), radius: 12, y: 10)
            .frame(width: 1024, height: 1024))
        r.scale = 1
        return r.nsImage
    }
}

/// The brand tile at the top of the approval panels: graphite tile, porcelain brackets, copper bar. Same size and
/// shadow as `IconTile`.
struct BrandTile: View {
    var size: CGFloat = 64
    var corner: CGFloat = 0.25
    var shadow = true
    static let graphite = Color(red: 0x12 / 255, green: 0x13 / 255, blue: 0x18 / 255)
    static let slate = Color(red: 0x30 / 255, green: 0x33 / 255, blue: 0x3C / 255)
    static let porcelain = Color(red: 0xF2 / 255, green: 0xF1 / 255, blue: 0xEC / 255)
    static let copper = Color(red: 0xB8 / 255, green: 0x64 / 255, blue: 0x2D / 255)
    static let copperLight = Color(red: 0xE8 / 255, green: 0xA0 / 255, blue: 0x6A / 255)

    var body: some View {
        // One Canvas, so the gradients are drawn, not masked: snapshots through cacheDisplay drop layer masks.
        Canvas { ctx, sz in
            let r = CGRect(origin: .zero, size: sz)
            let tile = Path(roundedRect: r, cornerRadius: sz.width * corner, style: .continuous)
            ctx.fill(tile, with: .linearGradient(Gradient(colors: [Self.slate, Self.graphite]), startPoint: .zero, endPoint: CGPoint(x: 0, y: sz.height)))
            let hair = max(1, sz.width / 100)
            ctx.stroke(Path(roundedRect: r.insetBy(dx: hair / 2, dy: hair / 2), cornerRadius: sz.width * corner - hair / 2, style: .continuous),
                       with: .color(.white.opacity(0.10)), lineWidth: hair)
            // The mark fills 62% of the tile, as in brand/src/icns-1024.svg.
            let t = BrandMark.fit(r.insetBy(dx: sz.width * 0.19, dy: sz.height * 0.19))
            ctx.fill(Path(BrandMark.brackets(in: t)), with: .color(Self.porcelain))
            let bar = Path(BrandMark.bar(in: t))
            let b = bar.boundingRect
            ctx.fill(bar, with: .linearGradient(Gradient(colors: [Self.copperLight, Self.copper]),
                                                startPoint: CGPoint(x: b.minX, y: b.minY), endPoint: CGPoint(x: b.maxX, y: b.maxY)))
        }
        .frame(width: size, height: size)
        .shadow(color: Self.graphite.opacity(shadow ? 0.35 : 0), radius: 10, y: 4)
        .accessibilityHidden(true)
    }
}

/// How wide the label column of a `DetailCard` is. 84 pt unless the card was given labels that need more.
private struct DetailLabelWidthKey: EnvironmentKey { static let defaultValue: CGFloat = 84 }
extension EnvironmentValues {
    var detailLabelWidth: CGFloat {
        get { self[DetailLabelWidthKey.self] }
        set { self[DetailLabelWidthKey.self] = newValue }
    }
}

struct DetailRow<Value: View>: View {
    let label: String
    @ViewBuilder var value: Value
    @Environment(\.detailLabelWidth) private var labelWidth
    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(label).font(.system(size: 12)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                .frame(width: labelWidth, alignment: .leading)
            value.frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(.horizontal, 14).padding(.vertical, 10)
        .accessibilityElement(children: .combine)
    }
}

struct DetailCard<Content: View>: View {
    /// The row labels of this card. A language whose labels are longer than 84 pt widens the whole column, so the
    /// values stay in line and no label is cut; with short labels (English) the column stays 84 pt.
    var labels: [String] = []
    @ViewBuilder var content: Content
    /// The widest label as the row draws it (12 pt system font) plus a point for rounding, at most 130 pt: past that a
    /// label wraps onto a second line instead of squeezing the value.
    static func labelWidth(for labels: [String]) -> CGFloat {
        let font = NSFont.systemFont(ofSize: 12)
        let widest = labels.map { ceil(($0 as NSString).size(withAttributes: [.font: font]).width) + 1 }.max() ?? 0
        return min(130, max(84, widest))
    }
    var body: some View {
        VStack(spacing: 0) { content }
            .environment(\.detailLabelWidth, Self.labelWidth(for: labels))
            .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(Color.primary.opacity(0.045)))
            .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(Color.primary.opacity(0.07)))
    }
}

struct CapsuleButton: ButtonStyle {
    var prominent = false
    var tint: Color = .accentColor
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 13, weight: prominent ? .semibold : .medium))
            .foregroundStyle(prominent ? Color.white : Color.primary)
            .frame(maxWidth: .infinity).frame(height: 32)
            .background(Capsule().fill(prominent ? tint : Color.primary.opacity(0.08)))
            .opacity(configuration.isPressed ? 0.8 : 1)
            .scaleEffect(configuration.isPressed ? 0.98 : 1)
            .contentShape(Capsule())
    }
}

struct FieldStyle: ViewModifier {
    var focused: Bool
    func body(content: Content) -> some View {
        content
            .textFieldStyle(.plain)
            .font(.system(size: 13))
            .padding(.horizontal, 12).frame(height: 32)
            .background(RoundedRectangle(cornerRadius: 9, style: .continuous).fill(Color.primary.opacity(0.05)))
            .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous)
                .strokeBorder(focused ? Color.accentColor.opacity(0.8) : Color.primary.opacity(0.12), lineWidth: focused ? 2 : 1))
    }
}

extension View {
    func field(focused: Bool) -> some View { modifier(FieldStyle(focused: focused)) }
}
