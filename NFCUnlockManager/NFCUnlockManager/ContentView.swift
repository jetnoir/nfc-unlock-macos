import SwiftUI

struct ContentView: View {
    @StateObject private var model = DaemonModel()
    @State private var selectedTab  = 0

    var body: some View {
        VStack(spacing: 0) {
            // ── Header bar ─────────────────────────────────────────────────
            HeaderBar(model: model)

            Divider()

            // ── Tab content ────────────────────────────────────────────────
            TabView(selection: $selectedTab) {
                UsersTab(model: model)
                    .tabItem { Label("Users", systemImage: "person.2") }
                    .tag(0)

                LogTab(model: model)
                    .tabItem { Label("Log", systemImage: "doc.text") }
                    .tag(1)
            }
            .padding(16)
        }
        .frame(minWidth: 640, minHeight: 480)
    }
}

// MARK: - Header bar (daemon status + reader list)

struct HeaderBar: View {
    @ObservedObject var model: DaemonModel

    var body: some View {
        HStack(spacing: 16) {
            // Daemon pill
            HStack(spacing: 6) {
                Circle()
                    .fill(model.status.isRunning ? Color.green : Color.red)
                    .frame(width: 8, height: 8)
                Text(model.status.isRunning ? "Daemon running" : "Daemon stopped")
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(model.status.isRunning ? .primary : .red)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(.quaternary, in: Capsule())

            // Readers
            if model.status.readers.isEmpty {
                Label("No reader detected", systemImage: "antenna.radiowaves.left.and.right.slash")
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
            } else {
                ForEach(model.status.readers, id: \.self) { r in
                    Label(r, systemImage: "antenna.radiowaves.left.and.right")
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }

            Spacer()

            // Start / Stop button
            Button(model.status.isRunning ? "Stop Daemon" : "Start Daemon") {
                if model.status.isRunning {
                    model.stopDaemon { _ in }
                } else {
                    model.startDaemon { _ in }
                }
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .background(.bar)
    }
}

// MARK: - Users tab

struct UsersTab: View {
    @ObservedObject var model: DaemonModel
    @State private var showAddSheet    = false
    @State private var confirmRemove: NFCUser? = nil
    @State private var verifyResult: String? = nil
    @State private var verifyOK: Bool = true

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("Registered Users")
                    .font(.headline)
                Spacer()
                Button {
                    showAddSheet = true
                } label: {
                    Label("Add User", systemImage: "plus")
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
            }

            if model.status.users.isEmpty {
                ContentUnavailableView(
                    "No users registered",
                    systemImage: "person.badge.plus",
                    description: Text("Tap \"+\" to register an NFC tag to a user account.")
                )
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                Table(model.status.users) {
                    TableColumn("Username") { user in
                        HStack(spacing: 6) {
                            Image(systemName: user.isActive ? "person.fill.checkmark" : "person.fill.xmark")
                                .foregroundStyle(user.isActive ? .green : .orange)
                            Text(user.id)
                                .fontWeight(.medium)
                        }
                    }
                    TableColumn("Tag UID") { user in
                        Text(user.uid)
                            .font(.system(.body, design: .monospaced))
                            .foregroundStyle(.secondary)
                    }
                    TableColumn("Status") { user in
                        Text(user.status.capitalized)
                            .foregroundStyle(user.isActive ? .green : .orange)
                    }
                    TableColumn("Actions") { user in
                        HStack(spacing: 6) {
                            // Active / Suspend toggle
                            if user.isActive {
                                Button("Suspend") { model.suspendUser(user.id) { _ in } }
                                    .buttonStyle(.bordered).controlSize(.mini).foregroundStyle(.orange)
                            } else {
                                Button("Activate") { model.activateUser(user.id) { _ in } }
                                    .buttonStyle(.bordered).controlSize(.mini).foregroundStyle(.green)
                            }

                            // Verify tag (dry-run EV2 auth)
                            Button {
                                model.verifyTag(user.id) { ok, msg in
                                    verifyOK = ok
                                    verifyResult = msg
                                }
                            } label: {
                                Label("Verify", systemImage: "checkmark.shield")
                            }
                            .buttonStyle(.bordered).controlSize(.mini)
                            .help("Tap the tag and confirm the stored key is correct.")

                            // Remove
                            Button(role: .destructive) { confirmRemove = user } label: {
                                Image(systemName: "trash")
                            }
                            .buttonStyle(.bordered).controlSize(.mini)
                        }
                    }
                }
                .tableStyle(.inset(alternatesRowBackgrounds: true))
            }
        }
        .alert(verifyResult ?? "", isPresented: Binding(
            get: { verifyResult != nil },
            set: { if !$0 { verifyResult = nil } }
        )) {
            Button("OK") { verifyResult = nil }
        } message: {
            Text(verifyOK ? "The tag and stored key are in sync." : "The tag key does not match. Re-register the user with the correct key.")
        }
        .sheet(isPresented: $showAddSheet) {
            AddUserSheet(model: model, isPresented: $showAddSheet)
        }
        .confirmationDialog(
            "Remove \(confirmRemove?.id ?? "")?",
            isPresented: Binding(
                get: { confirmRemove != nil },
                set: { if !$0 { confirmRemove = nil } }
            ),
            titleVisibility: .visible
        ) {
            Button("Remove", role: .destructive) {
                if let u = confirmRemove { model.removeUser(u.id) { _ in } }
                confirmRemove = nil
            }
            Button("Cancel", role: .cancel) { confirmRemove = nil }
        } message: {
            Text("This will delete the key and deregister the tag. The tag will no longer unlock this Mac.")
        }
    }
}

// MARK: - Add User sheet

struct AddUserSheet: View {
    @ObservedObject var model: DaemonModel
    @Binding var isPresented: Bool

    @State private var username  = ""
    @State private var uid       = ""
    @State private var keyHex    = ""
    @State private var isSaving  = false
    @State private var errorMsg  = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            Text("Register NFC Tag")
                .font(.title2.weight(.semibold))

            GroupBox {
                VStack(alignment: .leading, spacing: 12) {
                    LabeledField("macOS Username", placeholder: "e.g. stuart",
                                 text: $username)
                        .help("Must match your macOS account short name exactly.")

                    LabeledField("Tag UID (hex)", placeholder: "e.g. 046F30BA1E1E90",
                                 text: $uid)
                        .help("7-byte UID of the NTAG 424 DNA tag in hexadecimal. Run --status with a tag present to read it.")

                    HStack(alignment: .top, spacing: 8) {
                        LabeledField("AES-128 Key (32 hex chars)",
                                     placeholder: "32 hex characters",
                                     text: $keyHex)
                        Button("Generate") {
                            keyHex = model.generateKey()
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .padding(.top, 20)
                    }
                    .help("16-byte AES master key for this tag. Must match the key programmed on the tag. Click Generate to create a new random key.")
                }
                .padding(8)
            }

            if keyHex == String(repeating: "0", count: 32) || keyHex.isEmpty {
                HStack(spacing: 6) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                    Text("Using the factory default all-zeros key is fine for testing. Generate a unique key for production use.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            if !errorMsg.isEmpty {
                HStack(spacing: 6) {
                    Image(systemName: "xmark.circle.fill").foregroundStyle(.red)
                    Text(errorMsg).font(.caption).foregroundStyle(.red)
                }
            }

            HStack {
                Spacer()
                Button("Cancel") { isPresented = false }
                    .keyboardShortcut(.cancelAction)
                Button("Register Tag") { save() }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                    .disabled(!isValid || isSaving)
            }
        }
        .padding(24)
        .frame(width: 480)
    }

    private var isValid: Bool {
        !username.isEmpty &&
        uid.count >= 8 &&
        keyHex.count == 32 &&
        keyHex.allSatisfy({ $0.isHexDigit })
    }

    private func save() {
        isSaving = true
        errorMsg = ""
        model.addUser(username: username, uid: uid.uppercased(), keyHex: keyHex) { ok, msg in
            isSaving = false
            if ok {
                isPresented = false
            } else {
                errorMsg = msg.isEmpty ? "Failed. Check that the daemon is installed and the username is valid." : msg
            }
        }
    }
}

// MARK: - Log tab

struct LogTab: View {
    @ObservedObject var model: DaemonModel
    @State private var autoScroll = true

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Daemon Log")
                    .font(.headline)
                Spacer()
                Toggle("Auto-scroll", isOn: $autoScroll)
                    .toggleStyle(.switch)
                    .controlSize(.mini)
                Button("Clear") { model.logLines.removeAll() }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
            }

            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 2) {
                        ForEach(Array(model.logLines.enumerated()), id: \.offset) { idx, line in
                            Text(line)
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(logColor(for: line))
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .id(idx)
                        }
                    }
                    .padding(8)
                }
                .background(Color(nsColor: .textBackgroundColor))
                .clipShape(RoundedRectangle(cornerRadius: 6))
                .onChange(of: model.logLines.count) { _ in
                    if autoScroll, let last = model.logLines.indices.last {
                        proxy.scrollTo(last, anchor: .bottom)
                    }
                }
            }
        }
    }

    private func logColor(for line: String) -> Color {
        if line.contains("ERROR") || line.contains("mismatch") { return .red }
        if line.contains("SECURITY") || line.contains("rate-limit") { return .orange }
        if line.contains("Auth succeeded") || line.contains("Token written") { return .green }
        return .primary
    }
}

// MARK: - Helpers

struct LabeledField: View {
    let label: String
    let placeholder: String
    @Binding var text: String

    init(_ label: String, placeholder: String, text: Binding<String>) {
        self.label = label
        self.placeholder = placeholder
        self._text = text
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label)
                .font(.system(size: 11, weight: .medium))
                .foregroundStyle(.secondary)
            TextField(placeholder, text: $text)
                .textFieldStyle(.roundedBorder)
                .font(.system(.body, design: .monospaced))
        }
    }
}
