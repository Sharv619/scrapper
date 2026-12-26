# Launchpad Flutter client

Start the FastAPI host and generate an operator token using the [Launchpad setup guide](../README.md). On a physical phone, use the same operator-managed HTTPS origin documented there.

Open **Server**, enter the host origin and operator token, and select **Save and test**. The client remembers the origin and keeps the token in memory. Enter the token again after an app restart. For local development use `http://127.0.0.1:8080`, or `http://10.0.2.2:8080` for a server on the Android emulator's host. Remote origins require HTTPS.

```bash
flutter pub get
flutter run
```

Build Flutter web for the optional same-origin route with `flutter build web --base-href /flutter/`. FastAPI mounts the build at `/flutter/` when it is present at startup.

For a synthetic walkthrough, connect, ask a policy question, upload a sample PNG in Ghost, and inspect its protected preview and the corresponding Audit event. Run `flutter analyze` and `flutter test` for development checks.
