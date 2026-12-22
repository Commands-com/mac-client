import AppKit
import SwiftUI

/// Matches the Commands.com wordmark and desktop/renderer/index.html's original logo.
enum CommandsStyle {
    private static func adaptive(_ name: String, dark: UInt32, light: UInt32) -> Color {
        Color(nsColor: NSColor(name: NSColor.Name(name)) { appearance in
            let value = appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua ? dark : light
            return NSColor(srgbRed: CGFloat((value >> 16) & 255) / 255,
                           green: CGFloat((value >> 8) & 255) / 255,
                           blue: CGFloat(value & 255) / 255, alpha: 1)
        })
    }
    static let accent = adaptive("CommandsAccent", dark: 0x51A2FF, light: 0x1447E6)
    static let surface = adaptive("CommandsSurface", dark: 0x151B27, light: 0xFFFFFF)
    static let sidebar = adaptive("CommandsSidebar", dark: 0x111720, light: 0xF9FAFB)
    static let background = adaptive("CommandsBackground", dark: 0x0C1017, light: 0xF3F4F6)
    static let muted = adaptive("CommandsMuted", dark: 0x1C2534, light: 0xEEF2F7)
    static let online = adaptive("CommandsOnline", dark: 0x10B981, light: 0x047857)

    static func wordmark(size: CGFloat) -> Font {
        if let inter = NSFont(name: "Inter-Bold", size: size) { return Font(inter) }
        return .system(size: size, weight: .bold)
    }
}

struct BrandMark: View {
    var size: CGFloat = 32
    var body: some View {
        Canvas { context, dimensions in
            let scale = dimensions.width / 32
            context.scaleBy(x: scale, y: scale)
            let frame = Path(roundedRect: CGRect(x: 1, y: 1, width: 30, height: 30), cornerRadius: 4)
            context.fill(frame, with: .color(Color(red: 18 / 255, green: 25 / 255, blue: 41 / 255)))
            context.stroke(frame, with: .color(CommandsStyle.accent), style: StrokeStyle(lineWidth: 1.8, lineCap: .round, lineJoin: .round))
            var chevron = Path()
            chevron.move(to: CGPoint(x: 9, y: 10)); chevron.addLine(to: CGPoint(x: 16, y: 16)); chevron.addLine(to: CGPoint(x: 9, y: 22))
            context.stroke(chevron, with: .color(CommandsStyle.accent), style: StrokeStyle(lineWidth: 2.6, lineCap: .round, lineJoin: .round))
            context.fill(Path(CGRect(x: 21, y: 8, width: 2, height: 16)), with: .color(CommandsStyle.accent))
        }.frame(width: size, height: size).accessibilityHidden(true)
    }

    /// Keep the tray mark white instead of applying the system's template tint.
    static let menuBarImage: NSImage = {
        let image = NSImage(size: NSSize(width: 18, height: 18), flipped: true) { rect in
            let scale = rect.width / 32
            let transform = AffineTransform(scaleByX: scale, byY: scale)
            NSColor.white.setStroke(); NSColor.white.setFill()
            let outline = NSBezierPath(roundedRect: NSRect(x: 1, y: 1, width: 30, height: 30), xRadius: 4, yRadius: 4)
            outline.transform(using: transform); outline.lineWidth = 1.8 * scale; outline.stroke()
            let chevron = NSBezierPath()
            chevron.move(to: NSPoint(x: 9, y: 10)); chevron.line(to: NSPoint(x: 16, y: 16)); chevron.line(to: NSPoint(x: 9, y: 22))
            chevron.transform(using: transform); chevron.lineWidth = 2.6 * scale; chevron.lineCapStyle = .round; chevron.lineJoinStyle = .round; chevron.stroke()
            NSBezierPath(rect: NSRect(x: 21 * scale, y: 8 * scale, width: 2 * scale, height: 16 * scale)).fill()
            return true
        }
        image.isTemplate = false
        return image
    }()
}
