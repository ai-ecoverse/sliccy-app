import SwiftUI

struct WelcomeView: View {
    let store: WorkspaceStore
    @State private var browser: LocalBrowserChoice = .chrome
    @State private var profile = "six"
    var body: some View {
        // Scrolls, so its wrapped text never sets the window content's minimum height. Without
        // that the split view outgrows the window and pushes the sidebar's rows out of sight.
        GeometryReader { area in
            ScrollView {
                VStack(alignment: .leading, spacing: 28) {
                    Image(systemName: "circle.hexagongrid.fill")
                        .font(.system(size: 48, weight: .light)).foregroundStyle(.tint)
                    VStack(alignment: .leading, spacing: 10) {
                        Text("Your browser. Ready for SLICC.").font(.largeTitle).fontWeight(.semibold)
                        Text("Start a browser for your agent, then manage its access from here.")
                            .font(.title3).foregroundStyle(.secondary)
                    }
                    VStack(alignment: .leading, spacing: 18) {
                        LocalBrowserPicker(browser: $browser, profile: $profile)
                        Label("Keeps your existing SLICC tabs and sign-ins", systemImage: "arrow.trianglehead.clockwise")
                        Label("You choose when to offer shell access or credentials", systemImage: "switch.2")
                    }.font(.callout)
                    HStack(spacing: 16) {
                        Button { store.createLocalBrowser(name: "", browser: browser, profile: profile) } label: {
                            Label { Text("Start SLICC in \(browser.name)") } icon: {
                                BrowserIcon(bundleID: browser.bundleID)
                            }
                        }.buttonStyle(.borderedProminent).controlSize(.large)
                            .disabled(!browser.isInstalled || !LocalBrowserChoice.validProfile(profile))
                        Button("Join an existing session…") { store.startNew(remote: true) }.buttonStyle(.link)
                    }
                    Text("Browser control and the network relay start enabled. Shell, SFTP, credentials and screen capture start off. Your browser stays open when you disconnect.")
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: 580, alignment: .leading)
                .padding(40)
                .frame(maxWidth: .infinity, minHeight: area.size.height)
            }
            .scrollBounceBehavior(.basedOnSize)
        }
        .navigationTitle("Welcome to Sliccy")
    }
}
