# NetShield 4.0.2 test build

The other release notes and report.json describe the supplied 4.0.0 project. For this revision use Java 17, Flutter with Dart 3.13 or newer compatible with pubspec.lock, Android SDK 36, and the NDK version specified in android/app/build.gradle. Install Android SDK command-line tools and accept the SDK licenses. Run these commands from the directory containing pubspec.yaml.

```sh
flutter pub get
flutter test test/widget/dashboard_screen_test.dart test/widget/network_scanner_screen_test.dart
flutter build apk --release
(cd android && ./gradlew :app:testDebugUnitTest)
flutter build appbundle --release
```

Outputs are build/app/outputs/flutter-apk/app-release.apk and build/app/outputs/bundle/release/app-release.aab. When android/key.properties is absent the builds use the local debug signing key and are suitable for testing. For Play supply your upload key through android/key.properties following android/key.properties.example. Keep signing credentials outside shared archives.

On a test phone, start the listener and connect to its displayed port from another device on a Wi-Fi network that permits peer connections. Check the notification with the screen locked, refresh the dashboard, and compare the port and event time with the incident record. Repeat with the port occupied, the monitor stopped, and notification permission denied. On Android 10 and newer verify that device discovery can list reachable hosts while ARP verification remains unavailable. A passing sample report does not verify any of these device behaviors.

A manual GitHub Actions workflow is included. In a repository containing this project at its root, select Actions → NetShield Android test build → Run workflow. Download NetShield-4.0.2-test-packages after a successful run. The hosted workflow uses a temporary debug signing key.
