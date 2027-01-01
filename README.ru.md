# TunHub DPI Doctor

Сопоставляйте результаты проверок DNS, TLS, загрузок и QUIC с типами ваших узлов TunHub в защищённом локальном loopback-интерфейсе для Linux x64.

[English version](README.md) · [Страница установки](https://cybercat2033.github.io/tunhub-dpi-doctor/) · [Релизы](https://github.com/CyberCat2033/tunhub-dpi-doctor/releases)

## Возможности

- Выполняет проверки DNS, TLS, HTTP-загрузок и QUIC/UDP по запросу пользователя и сопоставляет результаты с типами узлов и флагами базового шаблона TunHub (`dns`, `fake-ip`, `sniffer`, `tun`, DoH/DoT).
- Открывает локальный веб-интерфейс на `127.0.0.1` с токеном сессии (все ресурсы встроены через `embed.FS`).
- Строгое соблюдение прав `plugin-session-v1` (`base_template.read`, `proxy_descriptors.names_only`, `ui.local_loopback`): не читает секреты узлов и не меняет конфигурацию TunHub.
- Сохраняет до 20 отчётов в `~/.cache/tunhub-dpi-doctor/reports` (в автономном режиме) или во временном каталоге сессии TunHub. Тестовые прогоны `--mock-probes` отчёты не сохраняют.
- Запускайте проверки только в сетях и на адресах, к проверке которых у вас есть доступ. Перед оценкой результатов провайдера учитывайте активный VPN-маршрут.

## Установка в TunHub

Укажите неизменяемый URL пакета v2 в установщике плагинов TunHub:

```text
https://github.com/CyberCat2033/tunhub-dpi-doctor/releases/download/v1.1.0/bundle.json
```

Отпечаток ключа подписи издателя:

- **Key ID:** `cybercat-studio-v1`
- **Алгоритм:** Ed25519
- **SHA-256 fingerprint:** `84bed439039a56788b08f022ef0fbfe8986df01c37ba0a8591776f74477cbaef`

Страница развёртывания: <https://cybercat2033.github.io/tunhub-dpi-doctor/>

## Локальная сборка и установка

```sh
./scripts/install.sh
```

Скрипт собирает статический бинарник Linux x64 в `~/.local/bin/tunhub-dpi-doctor`, регистрирует локальный манифест в `~/.local/share/tunhub/plugins/tunhub-dpi-doctor/`, создаёт ярлык запуска и (при наличии) добавляет правило `user-hygiene-gc` на 30 дней. Используйте один способ установки на один ID плагина.

## Автономный запуск

```sh
# Открыть в режиме окна приложения Chromium (если доступно)
tunhub-dpi-doctor --app

# Имитация проверок без сетевых запросов и сохранения отчётов
go run ./cmd/tunhub-dpi-doctor --mock-probes --no-open
```

## Разработка и подпись релизов

```sh
go test -race ./...
go vet ./...
node --check internal/ui/assets/app.js
```

Отправка тега `v*` запускает `.github/workflows/release.yml`, который собирает бинарник, упаковывает `tunhub-dpi-doctor.tar.gz`, `bundle.json` и `SHA256SUMS` через `scripts/package-release.py`, публикует GitHub Release и обновляет GitHub Pages.

- Для подписанных релизов задайте секрет репозитория `TUNHUB_PLUGIN_SIGNING_KEY` (приватный ключ Ed25519 в формате PKCS#8 PEM). Без него сборка выполнится с `--unsigned`.
- Необязательная переменная репозитория `TUNHUB_PLUGIN_KEY_ID` (по умолчанию `cybercat-studio-v1`).
