import Foundation
import os
import UserNotifications

/// The optional reminder to sync with Apple Passwords, as one local notification.
///
/// It says only how many items wait, never which: notification text can appear on the lock
/// screen and in Notification Center. VaultPass never syncs on its own; the reminder opens nothing
/// and only asks the user to start a sync, which macOS then asks them to approve.
@MainActor
final class AppleSyncReminderScheduler: AppleSyncReminderScheduling {
    nonisolated static let identifier = "vaultpass.appleSync.reminder"
    nonisolated private static let logger = Logger(subsystem: "com.vaultpass", category: "AppleSync")

    func requestPermission() async -> Bool {
        await Self.authorize()
    }

    func schedule(at date: Date?, waiting: Int) async -> Bool {
        await Self.replace(at: date, waiting: waiting)
    }

    // The notification center is used only inside these nonisolated functions, so it never
    // crosses from the main actor to the framework's own queues.
    nonisolated private static func authorize() async -> Bool {
        do {
            return try await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound])
        } catch {
            logger.error("Notification permission request failed")
            return false
        }
    }

    /// False when a reminder was due and could not be scheduled.
    nonisolated private static func replace(at date: Date?, waiting: Int) async -> Bool {
        let center = UNUserNotificationCenter.current()
        center.removePendingNotificationRequests(withIdentifiers: [identifier])
        guard let date else { return true }
        let settings = await center.notificationSettings()
        guard settings.authorizationStatus == .authorized || settings.authorizationStatus == .provisional else {
            logger.info("Sync reminder not scheduled: notifications are off for VaultPass")
            return false
        }
        let content = UNMutableNotificationContent()
        content.title = "Sync with Apple Passwords"
        content.body = waiting > 0
            ? "\(waiting) \(waiting == 1 ? "item waits" : "items wait") in VaultPass to be sent. Open VaultPass to sync; macOS asks you to approve."
            : "It is time to sync VaultPass with Apple Passwords. macOS asks you to approve each transfer."
        let trigger = UNTimeIntervalNotificationTrigger(timeInterval: max(60, date.timeIntervalSinceNow), repeats: false)
        do {
            try await center.add(UNNotificationRequest(identifier: identifier, content: content, trigger: trigger))
            return true
        } catch {
            logger.error("Sync reminder could not be scheduled")
            return false
        }
    }
}
