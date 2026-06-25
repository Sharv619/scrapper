# Launchpad Flutter Phone Demo

Flutter frontend for the Launchpad sovereign AI demo. The app is designed to work like the BackPocket OS phone setup: run the FastAPI server on your laptop, then point the phone app at the laptop LAN URL.

## Server Setup

From the repo root:

```bash
uvicorn api.server:app --host 0.0.0.0 --port 8080
```

Find the laptop LAN IP:

```bash
hostname -I
```

In the app, open `Server` and set:

```text
http://<laptop-ip>:8080
```

Android emulator preset:

```text
http://10.0.2.2:8080
```

Flutter web served by the same FastAPI server:

```text
http://<laptop-ip>:8080/flutter/
```

## Run

```bash
flutter pub get
flutter run
```

Build Flutter web for the single-server route:

```bash
flutter build web --base-href /flutter/
```

## Verify

```bash
flutter analyze
flutter test
```
