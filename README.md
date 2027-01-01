# Zapret iOS

Порт [zapret-discord-youtube](https://github.com/Flowseal/zapret-discord-youtube) на iPhone и iPad. Это локальный VPN-туннель (Network Extension) с движком десинхронизации DPI. Трафик никуда не уходит: всё обрабатывается на самом устройстве.

Установка через **AltStore** или SideStore, обновления приходят из источника AltStore.

## Две версии

| | **Zapret** | **Zapret Lite** |
|---|---|---|
| Apple ID в AltStore | платный (Developer Program) | **бесплатный** |
| Как ловится трафик | собственный VPN-туннель (Network Extension) | бесплатный [sing-box](https://sing-box.sagernet.org) из App Store → локальный SOCKS5 Zapret |
| Что ещё нужно | ничего | приложение sing-box (или Karing/Hiddify) |
| Если iOS выгрузит приложение | туннель работает дальше (он системный) | перестают работать YouTube и Discord, остальной трафик не страдает |

В полной версии тоже есть режим «Прокси + sing-box», переключается на главном экране.

## Установка

1. Добавьте источник в AltStore:
   ```
   https://raw.githubusercontent.com/a3276940-pixel/zapret-ios/main/altstore/source.json
   ```
   и установите **Zapret Lite** (бесплатный Apple ID) или **Zapret** (платный). IPA лежат и в [Releases](https://github.com/a3276940-pixel/zapret-ios/releases).
2. **Lite / режим прокси:** установите sing-box VT из App Store → в Zapret нажмите «Добавить в sing-box» → включите обход в Zapret → включите профиль Zapret в sing-box.
   **Полная версия:** нажмите кнопку питания и разрешите добавить VPN-профиль.
3. Вкладка **«Подбор»** проверяет стратегии в текущей сети. Прогоните её отдельно на Wi-Fi и на мобильном интернете.

### Как устроен режим прокси

```
Приложения ─► sing-box (VPN из App Store)
                 │ домены из списков zapret, UDP Discord     остальное ─► напрямую
                 ▼
          Zapret: byedpi на 127.0.0.1:10920–10923 (SOCKS5)
                 │ сокеты привязаны к физическому интерфейсу (IP_BOUND_IF), мимо VPN
                 ▼
             Интернет
```

- В фоне Zapret держит тихий аудиопоток, он смешивается с музыкой и не прерывает её. Не закрывайте приложение смахиванием.
- Под кнопкой питания отображается живой счётчик времени работы; двойные нажатия во время перехода игнорируются.
- Профиль sing-box по ссылке обновляется сам: GitHub Actions каждый день пересобирает rule-set из списков Flowseal + встроенных дополнений форка (`singbox/`).
- Профиль sing-box теперь **IPv4-only**: TUN получает только `172.19.0.1/30`, `dns.strategy = ipv4_only`, IPv6-маршруты блокируются правилом `ip_version: 6 -> block`, а QUIC/UDP 443 по умолчанию блокируется, чтобы YouTube, Discord и браузеры сразу переходили на TCP через Zapret.
- DNS по умолчанию — Quad9 DoH (`9.9.9.9`) с UDP-bootstrap; в профиле один SOCKS5-outbound на активный локальный порт Zapret (для профиля по ссылке — 10920), без urltest и мёртвых портов.
- Движок проверяет наличие реального IPv6-маршрута через физический интерфейс: без него домены резолвятся только в A-записи, а «сырые» IPv6-цели (`ATYP=0x04`) отклоняются стандартным SOCKS5 `REP=0x04`.
- `NWPathMonitor` игнорирует `utun*`, `ipsec*` и `lo0*`; перезапуск движка происходит только при смене физического интерфейса или его IPv4-шлюза, а не при старте/перезапуске sing-box.
- Встроенные дополнения форка лежат в `Resources/lists/list-extra.txt` (chess.com + CDN, домены Telegram web/desktop, пользовательские домены из Windows/Linux). Они всегда добавляются к общему списку и не стираются при обновлении списков Flowseal.
- Нужен sing-box 1.12 или новее.

### Настройка на iPad (бесплатный Apple ID)

1. Установите **Zapret Lite** из AltStore/SideStore (источник ниже) или из Releases. Не ставьте полную версию Zapret, если аккаунт Apple бесплатный: её VPN-туннель требует платных прав Network Extension.
2. Установите **sing-box** из App Store. Откройте Zapret Lite → **Настройки → Настройка sing-box → Добавить профиль в sing-box** (или кнопку «Добавить в sing-box» на главном экране). В sing-box разрешите VPN и включите профиль **Zapret**.
3. На главном экране Zapret Lite нажмите кнопку питания — должен появиться адрес `127.0.0.1:10920…10923`. В **Настройках** оставьте включённым «Работать в фоне (тихое аудио)».
4. Во вкладке **Списки → Общий** проверьте блок «Встроенные дополнения форка» (там `chess.com` и `chesscomfiles.com`). Свои домены можно добавить в «Ваши записи»; чтобы они попали в sing-box, используйте **Настройка sing-box → Экспортировать с моими списками** и импортируйте полученный JSON-профиль.
5. Во вкладке **Стратегии** начните с `general` для Wi-Fi и `Mobile (iOS)` для сотовой сети; запустите **Подбор** отдельно в каждой сети. Подбор теперь трёхэтапный: A — TLS 1.3/HTTP для YouTube, Google, Discord и Telegram; B — реальная загрузка 3 МБ с `googlevideo.com` с замером TTFB, скорости после первых 512 КБ, зависаний >2 с и сбросов; C — 8–16 параллельных потоков (быстрый режим — 8 и 1 МБ, полный — 12 и 3 МБ), чтобы выявить троттлинг по числу соединений. Если конкретный сайт не открывается, попробуйте другую стратегию.
6. В журнале Zapret Lite строка запуска должна содержать физический интерфейс (`en0`, `pdp_ip…`), а не `utun…`.

### Telegram

Домены Telegram web/desktop (`telegram.org`, `t.me`, `web.telegram.org` и т.д.) добавлены в встроенные дополнения и могут помочь только при блокировке по SNI/DPI. iOS-приложение Telegram использует MTProto по IP-адресам дата-центров, а не TLS/SNI; sing-box-профиль маршрутизирует по доменам. Если провайдер блокирует IP/порты Telegram (как в текущей сети Linux-машины, где TCP/443 к DC Telegram не устанавливается), обход DPI не поможет — нужен внешний прокси/VPN или встроенный прокси Telegram.

## Как это работает (VPN-режим)

```
Приложения ─► utun (NEPacketTunnelProvider)
                 │
                 ▼
          hev-socks5-tunnel (lwIP, tun → SOCKS5)
                 │ 127.0.0.1
                 ▼
          byedpi (группы правил как в general*.bat)
                 │ обычные сокеты + IP_TTL / MSG_OOB / сегментация
                 ▼
             Интернет
```

Приложение повторяет структуру `general*.bat`: правила разбиты на группы и применяются к первой подходящей.

| zapret (`--new` группы) | iOS |
|---|---|
| `--filter-udp=443` fake QUIC ×6 | UDP/443: фейковый QUIC Initial ×6 (тот же `quic_initial_www_google_com.bin`) или блокировка QUIC |
| `--filter-udp=19294-19344,50000-50100` discord/stun | UDP-фейк `ACTIVE_DISCORD_UDP.bin` ×6 |
| `--hostlist list-google.txt` | `--hosts` + стратегия YouTube |
| `--hostlist list-general.txt` (+user) | `--hosts` + основная стратегия |
| `--hostlist-exclude`, `--ipset-exclude` | группы без десинхронизации |
| `--ipset ipset-all.txt`, Game filter | режим ipset и Game filter |

### Что на iOS невозможно и чем заменено

На iOS без джейлбрейка нет raw-сокетов и WinDivert/NFQUEUE. Всё, что требует **самодельных TCP-пакетов**, повторить нельзя:

- `--dpi-desync=fake` для TCP с fooling `badseq` / `ts` / `md5sig`
- `--dpi-desync-split-seqovl` (перекрытие последовательности)
- `syndata`, `--ip-id=zero`

Поэтому каждая стратегия (general, ALT…ALT13, EXP, FAKE TLS AUTO*, SIMPLE FAKE*) переведена **по смыслу** на приёмы, которые работают через обычные сокеты:

- **split**: разрез ClientHello на сегменты (TCP_NODELAY);
- **disorder**: сегмент уходит с TTL=1 и доставляется ретрансмиссией не по порядку;
- **OOB / disoob**: байт с флагом URG;
- **tlsrec**: разбиение TLS-записи внутри SNI;
- **mod-http**: смена регистра заголовка Host.

UDP-фейки (QUIC, голос Discord, игры) работают **так же, как в оригинале**.

## Мобильные операторы

- **Отдельные профили** для Wi-Fi и сотовой сети. При смене сети движок перезапускается со своей стратегией без разрыва туннеля, кэш стратегий по IP сбрасывается (у оператора другой DPI).
- **Автоподбор при блокировке** (`--auto=torst,ssl_err` + `--tls-timeout`). Если соединение сброшено, повисло или ServerHello не пришёл, пробуются запасные приёмы. Удачный вариант запоминается для IP.
- **Стратегия «Mobile (iOS)»** рассчитана на CGNAT и мобильные DPI.
- **IPv6 через туннель**: многие операторы раздают IPv6, без этого YouTube по v6 шёл бы мимо обхода.
- **Настраиваемый TTL UDP-фейков** на случай, если голос Discord на мобильной сети не соединяется.
- **DNS over HTTPS** защищает от подмены DNS у оператора.
- Встроенный **подбор стратегии** (аналог `test zapret.ps1`) проверяет YouTube и Discord в текущей сети.

## Обновления

- **Приложение.** При пуше тега `vX.Y.Z` GitHub Actions собирает IPA, публикует релиз и дописывает версию в `altstore/source.json`. AltStore видит её и обновляет приложение. Приложение тоже проверяет источник само и предлагает обновиться через `altstore://install?url=…`.
- **Списки.** Раз в сутки скачиваются из репозитория Flowseal (`lists/*`, `.service/ipset-service.txt`): в туннеле, в приложении или вручную. Свои домены и IP добавляются в `*-user.txt` прямо в приложении. Встроенные дополнения форка (`Resources/lists/list-extra.txt`) подмешиваются автоматически и не зависят от обновлений Flowseal.

## Сборка

Нужен macOS с Xcode 26+. XcodeGen не требуется: проект `Zapret.xcodeproj` уже в репозитории.

```bash
git clone --recursive https://github.com/a3276940-pixel/zapret-ios
cd zapret-ios
./Native/build.sh          # byedpi + hev-socks5-tunnel → Native/build/lib
open Zapret.xcodeproj
```

Релиз:

```bash
git tag -a v1.0.1 -m "Что нового"
git push origin v1.0.1
```

## Лицензии

- Код приложения: MIT.
- Списки доменов и `.bin`-фейки: [zapret-discord-youtube](https://github.com/Flowseal/zapret-discord-youtube) (MIT, © bol-van, Flowseal).
- Движок десинхронизации: [byedpi](https://github.com/hufrea/byedpi) (MIT, © hufrea).
- tun2socks: [hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel) (MIT, © hev).
