import SwiftUI

@main
struct NFCUnlockManagerApp: App {
    var body: some Scene {
        MenuBarExtra("NFC Unlock", systemImage: "lock.open.fill") {
            ContentView()
                .frame(width: 700, height: 540)
        }
        .menuBarExtraStyle(.window)
    }
}
