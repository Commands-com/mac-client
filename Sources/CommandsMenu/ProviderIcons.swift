import AppKit
import CommandsCore
import SwiftUI

/// Embedded provider artwork works in both SwiftPM and Xcode builds.
/// Path data is respaced for the system SVG
/// reader; Gemini's logo depends on blur filters that reader skips, so it is
/// stored as a 96-pixel render of the same file.
enum ProviderBrand: String, CaseIterable, Identifiable {
    case claude, codex, gemini, ollama

    var id: String { rawValue }

    var title: String {
        switch self {
        case .claude: return "Claude"
        case .codex: return "Codex"
        case .gemini: return "Gemini"
        case .ollama: return "Ollama"
        }
    }

    /// The provider a new agent uses when its tile is chosen.
    var provider: LocalProvider {
        switch self {
        case .claude: return .claude
        case .codex: return .codex
        case .gemini: return .gemini
        case .ollama: return .ollama
        }
    }

    /// Codex and Ollama are one-colour marks, drawn in the surrounding text colour.
    var isMonochrome: Bool { self == .codex || self == .ollama }

    var image: NSImage { Self.images[self] ?? NSImage() }

    /// Sized for a menu row; AppKit tints the one-colour marks itself.
    var menuImage: NSImage { Self.menuImages[self] ?? NSImage() }

    private static let images: [ProviderBrand: NSImage] = Dictionary(uniqueKeysWithValues: allCases.compactMap { brand in
        let data = brand == .gemini ? Data(base64Encoded: geminiPNG, options: .ignoreUnknownCharacters) : Data(brand.svg.utf8)
        guard let data, let image = NSImage(data: data) else { return nil }
        image.isTemplate = brand.isMonochrome
        return (brand, image)
    })

    private static let menuImages: [ProviderBrand: NSImage] = Dictionary(uniqueKeysWithValues: images.compactMap { brand, image in
        guard let copy = image.copy() as? NSImage else { return nil }
        copy.size = NSSize(width: 16, height: 16); copy.isTemplate = brand.isMonochrome
        return (brand, copy)
    })

    private var svg: String {
        switch self {
        case .claude: return Self.claudeSVG
        case .codex: return Self.codexSVG
        case .ollama: return Self.ollamaSVG
        case .gemini: return ""
        }
    }

    private static let claudeSVG = ##"<svg xmlns="http://www.w3.org/2000/svg" shape-rendering="geometricPrecision" text-rendering="geometricPrecision" image-rendering="optimizeQuality" fill-rule="evenodd" clip-rule="evenodd" viewBox="0 0 512 509.64"><path fill="#D77655" d="M115.612 0 h280.775 C459.974 0 512 52.026 512 115.612 v278.415 c0 63.587 -52.026 115.612 -115.613 115.612 H115.612 C52.026 509.639 0 457.614 0 394.027 V115.612 C0 52.026 52.026 0 115.612 0 z"/><path fill="#FCF2EE" fill-rule="nonzero" d="M142.27 316.619 l73.655 -41.326 l1.238 -3.589 l-1.238 -1.996 l-3.589 -.001 l-12.31 -.759 l-42.084 -1.138 l-36.498 -1.516 l-35.361 -1.896 l-8.897 -1.895 l-8.34 -10.995 l.859 -5.484 l7.482 -5.03 l10.717 .935 l23.683 1.617 l35.537 2.452 l25.782 1.517 l38.193 3.968 h6.064 l.86 -2.451 l-2.073 -1.517 l-1.618 -1.517 l-36.776 -24.922 l-39.81 -26.338 l-20.852 -15.166 l-11.273 -7.683 l-5.687 -7.204 l-2.451 -15.721 l10.237 -11.273 l13.75 .935 l3.513 .936 l13.928 10.716 l29.749 23.027 l38.848 28.612 l5.687 4.727 l2.275 -1.617 l.278 -1.138 l-2.553 -4.271 l-21.13 -38.193 l-22.546 -38.848 l-10.035 -16.101 l-2.654 -9.655 c-.935 -3.968 -1.617 -7.304 -1.617 -11.374 l11.652 -15.823 l6.445 -2.073 l15.545 2.073 l6.547 5.687 l9.655 22.092 l15.646 34.78 l24.265 47.291 l7.103 14.028 l3.791 12.992 l1.416 3.968 l2.449 -.001 v-2.275 l1.997 -26.641 l3.69 -32.707 l3.589 -42.084 l1.239 -11.854 l5.863 -14.206 l11.652 -7.683 l9.099 4.348 l7.482 10.716 l-1.036 6.926 l-4.449 28.915 l-8.72 45.294 l-5.687 30.331 h3.313 l3.792 -3.791 l15.342 -20.372 l25.782 -32.227 l11.374 -12.789 l13.27 -14.129 l8.517 -6.724 l16.1 -.001 l11.854 17.617 l-5.307 18.199 l-16.581 21.029 l-13.75 17.819 l-19.716 26.54 l-12.309 21.231 l1.138 1.694 l2.932 -.278 l44.536 -9.479 l24.062 -4.347 l28.714 -4.928 l12.992 6.066 l1.416 6.167 l-5.106 12.613 l-30.71 7.583 l-36.018 7.204 l-53.636 12.689 l-.657 .48 l.758 .935 l24.164 2.275 l10.337 .556 h25.301 l47.114 3.514 l12.309 8.139 l7.381 9.959 l-1.238 7.583 l-18.957 9.655 l-25.579 -6.066 l-59.702 -14.205 l-20.474 -5.106 l-2.83 -.001 v1.694 l17.061 16.682 l31.266 28.233 l39.152 36.397 l1.997 8.999 l-5.03 7.102 l-5.307 -.758 l-34.401 -25.883 l-13.27 -11.651 l-30.053 -25.302 l-1.996 -.001 v2.654 l6.926 10.136 l36.574 54.975 l1.895 16.859 l-2.653 5.485 l-9.479 3.311 l-10.414 -1.895 l-21.408 -30.054 l-22.092 -33.844 l-17.819 -30.331 l-2.173 1.238 l-10.515 113.261 l-4.929 5.788 l-11.374 4.348 l-9.478 -7.204 l-5.03 -11.652 l5.03 -23.027 l6.066 -30.052 l4.928 -23.886 l4.449 -29.674 l2.654 -9.858 l-.177 -.657 l-2.173 .278 l-22.37 30.71 l-34.021 45.977 l-26.919 28.815 l-6.445 2.553 l-11.173 -5.789 l1.037 -10.337 l6.243 -9.2 l37.257 -47.392 l22.47 -29.371 l14.508 -16.961 l-.101 -2.451 h-.859 l-98.954 64.251 l-17.618 2.275 l-7.583 -7.103 l.936 -11.652 l3.589 -3.791 l29.749 -20.474 l-.101 .102 l.024 .101 z"/></svg>"##

    private static let codexSVG = ##"<svg viewBox="0 0 512 512" xmlns="http://www.w3.org/2000/svg" fill="#fff" fill-rule="evenodd" clip-rule="evenodd" stroke-linejoin="round" stroke-miterlimit="2"><path d="M474.123 209.81 c11.525 -34.577 7.569 -72.423 -10.838 -103.904 c-27.696 -48.168 -83.433 -72.94 -137.794 -61.414 a127.14 127.14 0 0 0 -95.475 -42.49 c-55.564 0 -104.936 35.781 -122.139 88.593 c-35.781 7.397 -66.574 29.76 -84.637 61.414 c-27.868 48.167 -21.503 108.72 15.826 150.007 c-11.525 34.578 -7.569 72.424 10.838 103.733 c27.696 48.34 83.433 73.111 137.966 61.585 c24.084 27.18 58.833 42.835 95.303 42.663 c55.564 0 104.936 -35.782 122.139 -88.594 c35.782 -7.397 66.574 -29.76 84.465 -61.413 c28.04 -48.168 21.676 -108.722 -15.654 -150.008 v-.172 z m-39.567 -87.218 c11.01 19.267 15.139 41.803 11.354 63.65 c-.688 -.516 -2.064 -1.204 -2.924 -1.72 l-101.152 -58.49 a16.965 16.965 0 0 0 -16.687 0 L206.621 194.5 v-50.232 l97.883 -56.597 c45.587 -26.32 103.732 -10.666 130.052 34.921 z m-227.935 104.42 l49.888 -28.9 l49.887 28.9 v57.63 l-49.887 28.9 l-49.888 -28.9 v-57.63 z m23.223 -191.81 c22.364 0 43.867 7.742 61.07 22.02 c-.688 .344 -2.064 1.204 -3.097 1.72 L186.666 117.26 c-5.161 2.925 -8.258 8.43 -8.258 14.45 v136.934 l-43.523 -25.116 V130.333 c0 -52.64 42.491 -95.13 95.131 -95.302 l-.172 .172 z M52.14 168.697 c11.182 -19.268 28.557 -34.062 49.544 -41.803 V247.14 c0 6.02 3.097 11.354 8.258 14.45 l118.354 68.295 l-43.695 25.288 l-97.711 -56.425 c-45.415 -26.32 -61.07 -84.465 -34.75 -130.052 z m26.665 220.71 c-11.182 -19.095 -15.139 -41.802 -11.354 -63.65 c.688 .516 2.064 1.204 2.924 1.72 l101.152 58.49 a16.965 16.965 0 0 0 16.687 0 l118.354 -68.467 v50.232 l-97.883 56.425 c-45.587 26.148 -103.732 10.665 -130.052 -34.75 h.172 z m204.54 87.39 c-22.192 0 -43.867 -7.741 -60.898 -22.02 a62.439 62.439 0 0 0 3.097 -1.72 l101.152 -58.317 c5.16 -2.924 8.429 -8.43 8.257 -14.45 V243.527 l43.523 25.116 v113.022 c0 52.64 -42.663 95.303 -95.131 95.303 v-.172 z M461.22 343.303 c-11.182 19.267 -28.729 34.061 -49.544 41.63 V264.687 c0 -6.021 -3.097 -11.526 -8.257 -14.45 L284.893 181.77 l43.523 -25.116 l97.883 56.424 c45.587 26.32 61.07 84.466 34.75 130.053 l.172 .172 z" fill-rule="nonzero"/></svg>"##

    private static let ollamaSVG = ##"<svg fill="none" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512"><path fill-rule="evenodd" clip-rule="evenodd" d="M168.64 23.253 c4.608 1.814 8.768 4.8 12.544 8.747 c6.293 6.528 11.605 15.872 15.659 26.944 c4.074 11.136 6.72 23.467 7.722 35.84 a107.824 107.824 0 0 1 43.712 -13.568 l1.088 -.085 c18.56 -1.494 36.907 1.856 52.907 10.112 a103.091 103.091 0 0 1 6.336 3.626 c1.067 -12.138 3.669 -24.192 7.68 -35.072 c4.053 -11.093 9.365 -20.416 15.637 -26.965 a35.628 35.628 0 0 1 12.566 -8.747 c5.482 -2.133 11.306 -2.517 16.981 -.896 c8.555 2.432 15.893 7.851 21.675 15.723 c5.29 7.19 9.258 16.405 11.968 27.456 c4.906 19.925 5.76 46.144 2.453 77.76 l1.131 .853 l.554 .406 c16.15 12.288 27.392 29.802 33.344 50.133 c9.28 31.723 4.608 67.307 -11.392 87.211 l-.384 .448 l.043 .064 c8.896 16.256 14.293 33.429 15.445 51.2 l.043 .64 c1.365 22.72 -4.267 45.589 -17.365 68.053 l-.15 .213 l.214 .512 c10.069 24.683 13.226 49.536 9.344 74.368 l-.128 .832 a13.888 13.888 0 0 1 -15.936 11.435 a13.83 13.83 0 0 1 -11.31 -10.43 a13.828 13.828 0 0 1 -.21 -5.399 c3.562 -22.038 .213 -44.139 -10.24 -66.624 a13.713 13.713 0 0 1 .853 -13.163 l.085 -.128 c12.886 -19.712 18.219 -39.04 17.067 -58.027 c-.981 -16.618 -6.933 -32.938 -17.067 -48.49 a13.737 13.737 0 0 1 3.84 -18.902 l.192 -.128 c5.184 -3.392 9.963 -12.053 12.374 -23.893 a90.218 90.218 0 0 0 -2.027 -42.112 c-4.373 -14.933 -12.373 -27.392 -23.573 -35.904 c-12.694 -9.685 -29.504 -14.357 -50.774 -13.013 a13.93 13.93 0 0 1 -13.482 -7.915 c-6.699 -14.187 -16.47 -24.341 -28.651 -30.635 a70.145 70.145 0 0 0 -37.803 -7.082 c-26.56 2.112 -49.984 17.088 -56.96 35.968 a13.91 13.91 0 0 1 -13.013 9.066 c-22.763 .043 -40.384 5.376 -53.269 14.998 c-11.136 8.32 -18.731 19.946 -22.742 33.877 a86.824 86.824 0 0 0 -1.45 40.235 c2.389 11.904 7.061 21.76 12.416 27.072 l.17 .149 c4.523 4.416 5.483 11.307 2.326 16.747 c-7.68 13.269 -13.419 33.045 -14.358 52.053 c-1.066 21.717 3.968 40.576 15.339 54.101 l.341 .406 a13.711 13.711 0 0 1 2.027 14.72 c-12.288 26.368 -16.064 48.042 -11.989 65.109 a13.91 13.91 0 0 1 -27.072 6.357 c-5.184 -21.717 -1.664 -46.592 10.09 -74.624 l.299 -.746 l-.17 -.256 a92.574 92.574 0 0 1 -12.758 -27.926 l-.107 -.405 a122.965 122.965 0 0 1 -3.776 -38.08 c.939 -19.413 5.931 -39.296 13.27 -55.253 l.256 -.555 l-.043 -.043 c-6.25 -8.917 -10.88 -20.33 -13.44 -32.96 l-.107 -.512 a114.176 114.176 0 0 1 1.984 -53.12 c5.59 -19.52 16.576 -36.288 32.768 -48.405 c1.28 -.96 2.624 -1.92 3.968 -2.816 c-3.392 -31.851 -2.538 -58.24 2.39 -78.293 c2.709 -11.051 6.698 -20.267 11.989 -27.456 c5.76 -7.851 13.099 -13.27 21.653 -15.723 c5.675 -1.621 11.52 -1.259 17.003 .896 v.021 z m87.808 193.92 c19.968 0 38.4 6.678 52.181 18.24 c13.44 11.243 21.44 26.347 21.44 41.387 c0 18.944 -8.661 33.707 -24.17 43.136 c-13.227 8 -30.955 11.883 -51.264 11.883 c-21.526 0 -39.915 -5.526 -53.184 -15.659 c-13.163 -10.027 -20.544 -24.107 -20.544 -39.36 c0 -15.083 8.49 -30.229 22.528 -41.515 c14.25 -11.456 33.066 -18.112 53.013 -18.112 z m0 19.115 a65.498 65.498 0 0 0 -40.875 13.867 c-9.834 7.893 -15.402 17.813 -15.402 26.666 c0 9.131 4.48 17.686 13.013 24.192 c9.707 7.403 23.979 11.691 41.451 11.691 c17.045 0 31.424 -3.136 41.216 -9.088 c9.877 -5.973 14.933 -14.635 14.933 -26.816 c0 -9.024 -5.248 -18.987 -14.571 -26.795 c-10.325 -8.64 -24.32 -13.717 -39.765 -13.717 z m14.123 25.813 l.085 .086 a7.431 7.431 0 0 1 -1.195 10.453 l-6.229 4.907 v9.514 a7.999 7.999 0 0 1 -8.021 7.958 a8.004 8.004 0 0 1 -8.022 -7.958 v-9.813 l-5.781 -4.651 a7.4 7.4 0 0 1 -1.109 -10.453 a7.53 7.53 0 0 1 10.538 -1.088 l4.587 3.669 l4.693 -3.712 a7.533 7.533 0 0 1 10.454 1.088 z m-107.52 -40.938 c10.197 0 18.496 8.32 18.496 18.581 a18.564 18.564 0 0 1 -18.518 18.581 a18.559 18.559 0 0 1 -18.496 -18.56 a18.565 18.565 0 0 1 5.399 -13.129 a18.609 18.609 0 0 1 13.119 -5.473 z m185.728 0 c10.24 0 18.517 8.32 18.517 18.581 a18.559 18.559 0 0 1 -18.517 18.581 a18.56 18.56 0 0 1 -18.496 -18.56 a18.56 18.56 0 0 1 18.496 -18.602 z M158.72 49.067 l-.064 .042 a14.06 14.06 0 0 0 -6.08 5.078 l-.107 .128 c-2.944 4.032 -5.504 9.962 -7.424 17.749 c-3.626 14.763 -4.608 34.795 -2.645 59.349 c9.173 -2.73 19.179 -4.437 29.952 -5.056 l.213 -.021 l.406 -.725 a69.41 69.41 0 0 1 3.157 -5.099 c2.624 -16.448 .469 -36.096 -5.397 -52.139 c-2.859 -7.765 -6.336 -13.866 -9.664 -17.344 a13.403 13.403 0 0 0 -2.283 -1.92 l-.064 -.042 z m195.712 .853 l-.043 .021 a13.396 13.396 0 0 0 -2.282 1.92 c-3.328 3.478 -6.827 9.6 -9.664 17.366 c-6.187 16.938 -8.256 37.888 -4.907 54.869 l1.237 2.069 l.171 .299 h.64 a110.599 110.599 0 0 1 31.275 4.523 c1.834 -23.979 .81 -43.584 -2.731 -58.07 c-1.92 -7.786 -4.48 -13.717 -7.445 -17.749 l-.086 -.128 a14.054 14.054 0 0 0 -6.08 -5.099 h-.085 v-.021 z" fill="#fff"/></svg>"##

    private static let geminiPNG = """
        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
        SUVORK5CYII=
        """
}

extension LocalProvider {
    /// Claude's two runtimes share one logo.
    var brand: ProviderBrand {
        switch self {
        case .claude, .claudeCLI: return .claude
        case .codex: return .codex
        case .gemini: return .gemini
        case .ollama: return .ollama
        }
    }
}

struct ProviderIcon: View {
    let brand: ProviderBrand
    var size: CGFloat = 28

    var body: some View {
        Image(nsImage: brand.image)
            .renderingMode(brand.isMonochrome ? .template : .original)
            .resizable().interpolation(.high).aspectRatio(contentMode: .fit)
            .frame(width: size, height: size)
            .accessibilityHidden(true)
    }
}
