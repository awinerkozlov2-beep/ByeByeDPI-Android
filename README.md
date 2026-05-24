# ByeByeDPI for Android

DPI circumvention tool for Android, inspired by GoodbyeDPI / ByeByeDPI (Windows).

## Features

- 🛡️ DPI bypass via local VPN (no root required)
- 📶 5 bypass modes (Auto, 1-5)
- 📝 Domain blacklist
- 🔧 Custom DNS server
- ▶️ Auto-start on boot
- 🇷🇺 Русский язык

## Build

### Requirements
- Android SDK 34
- JDK 17
- Gradle 8.2+

### Build APK

```bash
./gradlew assembleDebug
```

APK will be at: `app/build/outputs/apk/debug/app-debug.apk`

### Release build

```bash
./gradlew assembleRelease
```

## DPI Bypass Modes

| Mode | Description |
|------|-------------|
| Auto | Automatic mode selection |
| 1 | Basic: HTTP header fragmentation on port 443 |
| 2 | + Remove Accept-Encoding, force HTTP fragmentation |
| 3 | + Fragment all TCP segments |
| 4 | + TTL manipulation for SYN packets |
| 5 | All techniques combined (most aggressive) |

## How It Works

1. Local VPN intercepts all device traffic
2. TCP packets are analyzed for HTTP headers
3. HTTP request headers are fragmented (split into pieces)
4. DPI cannot match fragmented headers against blocking rules
5. Traffic passes through to destination unmodified

Based on: https://github.com/ValdikSS/GoodbyeDPI

## License

GPL-3.0
