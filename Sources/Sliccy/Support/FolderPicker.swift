import AppKit

@MainActor
enum FolderPicker {
    static let demoMessage = "This preview saves the folder path only. Nothing is read or shared."
    static let localMessage = "SLICC can read this folder while the session is linked. Changes stay off until you allow them."

    static func choose(message: String = demoMessage, completion: @escaping @MainActor (URL?) -> Void) {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.allowsMultipleSelection = false
        panel.prompt = "Choose Folder"
        panel.message = message
        panel.begin { result in completion(result == .OK ? panel.url : nil) }
    }
}
