<p align="center">
  <img src="assets/icon.png" width="128" height="128" alt="Process Guard Icon" />
</p>

<h1 align="center">Process Guard</h1>

<p align="center">
  Лёгкое нативное меню-бар приложение для macOS (Swift + AppKit), которое находит и безопасно завершает осиротевшие MCP / dev-процессы и процессы с высокой нагрузкой на CPU.
</p>

<p align="center">
  <em>Lightweight native macOS menu bar utility to detect and safely clean up orphaned MCP/dev processes and high-CPU tasks.</em>
</p>

---

## Зачем это нужно

При перезапуске AI-клиентов и IDE (Antigravity, Cursor, Claude Code, Codex, OpenCode и др.) локальные stdio MCP-серверы (`node`, `python`) иногда не завершаются вместе с родителем и остаются висеть в системе с `PPID = 1`. В некоторых случаях закрытый `stderr`/`stdout` приводит к бесконечному циклу `EPIPE` и нагрузке **~100% CPU**, из-за чего тормозит и система, и сами MCP-инструменты.

**Process Guard** сидит в строке меню macOS, почти не расходует ресурсы (`0% CPU`, ~25 МБ RAM) и позволяет вовремя находить и чистить такие процессы.

## Возможности

- **Осиротевшие MCP / dev-процессы (`PPID = 1`)** — автоматически обнаруживает зависшие экземпляры `open-figma-mcp`, `mcp-server.mjs`, `illustrator-mcp`, `ableton-mcp`, `chrome-devtools-mcp`, `daemon-cli.mjs` и других MCP-серверов.
- **Мониторинг нагрузки CPU (≥ 50%)** — показывает любые пользовательские процессы с высоким потреблением CPU для ручного разбора.
- **Компактный нативный интерфейс** — окно автоматически подстраивается под размер списка (маленькое, когда всё чисто; плавно расширяется при появлении процессов).
- **Безопасное завершение** — сначала отправляет `SIGTERM`, и только если процесс не закрылся за ~1.2 с, выполняет `SIGKILL`. Ручное завершение всегда требует подтверждения в диалоге macOS.
- **Режим «Автоочистка PPID=1»** — опциональный переключатель (по умолчанию выключен). Автоматически завершает **только** осиротевшие MCP-процессы (`PPID = 1`), не трогая защищённые службы и процессы с высоким CPU.
- **Автоскан (30 с)** — периодическая проверка в фоне; состояние переключателей сохраняется между запусками.
- **Без сторонних зависимостей** — чистый Swift + AppKit, собирается стандартным `swiftc`.

## Защищённые процессы (не затрагиваются)

- Фоновые службы моста: `bridge-service.mjs`, `bridge-watchdog.mjs`, `figma_agent`
- Системные и базовые GUI-процессы macOS: `kernel_task`, `launchd`, `WindowServer`, `loginwindow`, `coreaudiod`, `Finder`, `Dock`, `SystemUIServer`, `ControlCenter` и др.
- Сам `ProcessGuard`

## Установка

### Вариант 1: Готовое приложение из Releases

1. Скачайте `ProcessGuard-v1.0.0-macOS.zip` на странице [Releases](../../releases).
2. Распакуйте и переместите `ProcessGuard.app` в `/Applications` или `~/Applications`.
3. Приложение подписано локально (ad-hoc, без платной Apple Developer подписи). Если macOS заблокирует первый запуск, снимите карантин командой:

```bash
xattr -dr com.apple.quarantine /Applications/ProcessGuard.app
```
*(или `~/Applications/ProcessGuard.app`, если положили туда)*

### Вариант 2: Сборка из исходников

Требования: **macOS 13+** и Xcode Command Line Tools (`xcode-select --install`).

```bash
git clone https://github.com/vitalykozik-ctrl/process-guard.git
cd process-guard
chmod +x build.sh
./build.sh
open ~/Applications/ProcessGuard.app
```

Скрипт `build.sh`:
- компилирует `src/main.swift` с оптимизацией (`-O`);
- автоматически собирает `AppIcon.icns` из `assets/icon.png` (иконка приложения в Finder / Applications / Spotlight; иконка в строке меню остаётся минималистичной системной `waveform.path.ecg`);
- подписывает бандл локальной ad-hoc подписью;
- устанавливает копию в `~/Applications/ProcessGuard.app`.

## Настройка под себя

Порог CPU, список защищённых процессов и сигнатуры MCP-серверов находятся в начале `ProcessScanner` в файле [src/main.swift](src/main.swift):
- `cpuThreshold` — порог загрузки CPU (по умолчанию `50.0%`);
- `protectedSubstrings` — подстроки команд, которые никогда не считаются осиротевшими;
- `mcpSignatures` — сигнатуры команд для автоопределения MCP/dev-процессов при `PPID = 1`.

После правок просто перезапустите `./build.sh`.

## English Summary

**Process Guard** is a lightweight native macOS menu bar utility (Swift + AppKit, zero dependencies) that helps keep AI/MCP workflows snappy by detecting:

1. **Orphaned MCP/dev processes (`PPID = 1`)** that keep running after an IDE or AI client restarts (including processes stuck at 100% CPU on broken `stderr`/`stdout` pipes).
2. **High-CPU user processes (≥ 50%)** shown for manual review with confirmation dialogs.

**Features:** compact auto-sizing popover, safe termination (`SIGTERM` → `SIGKILL` fallback), optional auto-cleanup strictly for orphaned `PPID = 1` MCP processes (off by default), protected whitelist for daemons and core macOS processes, and a one-command build (`./build.sh`).

## Лицензия

[MIT](LICENSE)
