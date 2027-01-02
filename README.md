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
- Профиль sing-box теперь **IPv4-only**: TUN получает только `172.19.0.1/30` (MTU 1400, stack system), `dns.strategy = ipv4_only`, IPv6-трафик и QUIC/UDP 443 отклоняются правилами `reject` с методом по умолчанию (TCP RST / ICMP port unreachable, без `method: drop` и устаревшего outbound `block`), чтобы приложения не ждали QUIC-таймаут, а сразу переходили на TCP через Zapret.
- DNS по умолчанию — Quad9 DoH (`9.9.9.9`, `dns-remote`), резолвер по умолчанию для маршрутов — локальный `dns-local`; в профиле один SOCKS5-outbound на активный локальный порт Zapret (для профиля по ссылке — 10920), без urltest и мёртвых портов. Профиль по ссылке требует sing-box 1.14+ (в актуальной версии App Store используется `http_clients`/`route.default_http_client` вместо устаревшего `download_detour`; 1.12/1.13 не понимают новые поля), а экспортируемый локальный профиль со встроенным rule-set совместим с 1.12+.
- Движок проверяет наличие реального IPv6-маршрута через физический интерфейс: без него домены резолвятся только в A-записи, а «сырые» IPv6-цели (`ATYP=0x04`) отклоняются стандартным SOCKS5 `REP=0x08` (Address type not supported).
- `NWPathMonitor` игнорирует `utun*`, `ipsec*` и `lo0*`; перезапуск движка происходит только при смене физического интерфейса или его IPv4-шлюза, а не при старте/перезапуске sing-box.
- Встроенные дополнения форка лежат в `Resources/lists/list-extra.txt` (chess.com + CDN, домены Telegram web/desktop, пользовательские домены из Windows/Linux). Они всегда добавляются к общему списку и не стираются при обновлении списков Flowseal.
- Если оператор режет часть ресурсов по IP (например, зарубежный `googlevideo.com`/YouTube или прямые DC Telegram в Пушкино/Московской области), используйте один из гибридных профилей — `singbox/hybrid-routing.example.json` (локальный GGC напрямую) или `singbox/youtube-proxy.example.json` (DNS и весь YouTube/Google video plane через внешний прокси, рекомендуется при сломанном GGC) — либо вставьте правила из раздела «Гибридная маршрутизация sing-box» ниже.

### Настройка на iPad (бесплатный Apple ID)

1. Установите **Zapret Lite** из AltStore/SideStore (источник ниже) или из Releases. Не ставьте полную версию Zapret, если аккаунт Apple бесплатный: её VPN-туннель требует платных прав Network Extension.
2. Установите **sing-box** из App Store. Откройте Zapret Lite → **Настройки → Настройка sing-box → Добавить профиль в sing-box** (или кнопку «Добавить в sing-box» на главном экране). В sing-box разрешите VPN и включите профиль **Zapret**.
3. На главном экране Zapret Lite нажмите кнопку питания — должен появиться адрес `127.0.0.1:10920…10923`. В **Настройках** оставьте включённым «Работать в фоне (тихое аудио)».
4. Во вкладке **Списки → Общий** проверьте блок «Встроенные дополнения форка» (там `chess.com` и `chesscomfiles.com`). Свои домены можно добавить в «Ваши записи»; чтобы они попали в sing-box, используйте **Настройка sing-box → Экспортировать с моими списками** и импортируйте полученный JSON-профиль.
5. Во вкладке **Стратегии** начните с `general` для Wi-Fi и `Mobile (iOS)` для сотовой сети; запустите **Подбор** отдельно в каждой сети. Подбор трёхэтапный: A — TLS 1.3/HTTP для YouTube, Google, Discord и Telegram; B — всегда реальная загрузка 3 МБ (`Range: bytes=0-3145727`) с `googlevideo.com` с замером TTFB, средней и устойчивой скорости после первых 512 КБ, зависаний >2 с и сбросов; C — всегда 12 параллельных запросов (10 срезов по 512 КБ с `googlevideo.com`, превью `ytimg.com` и аватар `ggpht.com`), чтобы выявить троттлинг по числу соединений. Ссылка `googlevideo` резолвится через локальный SOCKS-порт проверяемого движка (прямой запрос — только запасной вариант), поэтому подбор работает и при включённом VPN sing-box. Быстрый режим проверяет избранные стратегии, полный — все. Если конкретный сайт не открывается, попробуйте другую стратегию.
6. В журнале Zapret Lite строка запуска должна содержать физический интерфейс (`en0`, `pdp_ip…`), а не `utun…`.

### Telegram (встроенный tg-ws-proxy)

В приложение встроен локальный MTProto→WebSocket прокси (идея и крипто-схема [Flowseal/tg-ws-proxy](https://github.com/Flowseal/tg-ws-proxy), iOS-реализация на основе [mIwr/tg-ws-proxy-ios](https://github.com/mIwr/tg-ws-proxy-ios), MIT). Он запускается вместе с обходом в обоих режимах и слушает `127.0.0.1:1443` (при занятом порте — 1444…1448).

1. Включите обход в Zapret (в режиме прокси также включите профиль Zapret в sing-box).
2. На главном экране в карточке **Telegram** нажмите **«Открыть в Telegram»** (или скопируйте ссылку `tg://proxy?server=127.0.0.1&port=1443&secret=dd…` и добавьте прокси вручную в Telegram → Настройки → Данные и память → Прокси).
3. Секрет генерируется один раз, а выбранный порт запоминается в App Group, поэтому ссылка `tg://` не меняется между запусками (даже если порт 1443 был занят и выбран 1444…1448).

Как это работает: Telegram подключается к локальному MTProto-прокси на `127.0.0.1`; приложение переупаковывает поток в WSS к `kws*.web.telegram.org` (SNI `kws*.web.telegram.org`, IP дата-центров Telegram; DC203 использует WSS-эндпоинт DC2) или, для DC без WebSocket и при сбое WSS, отдаёт по TCP. Домены `telegram.org` уже есть в списках обхода и профиле sing-box, поэтому WSS-соединения попадают в byedpi через sing-box (режим прокси) или собственный туннель (режим VPN) и десинхронизируются как обычный TLS. В настройках прокси Telegram можно выключить. В VPN-режиме для Telegram-прокси включается отдельный keep-alive приложения (тихое аудио и фоновая задача); в режиме прокси используется общий keep-alive (тихое аудио, если оно включено в настройках).

### Журналы и диагностика

Вкладка **«Журналы»** показывает хвост выбранного журнала (туннель, byedpi, tun2socks, подбор) и автоматически обновляется. Кнопкой «Поделиться» можно сохранить один журнал с понятным именем (`zapret-lite-2027-01-02-123456-tunnel.log`), а кнопкой **«Скачать диагностику (все журналы)»** — один текстовый файл `zapret-<lite|full>-<дата-время>-diagnostics.txt` с версией/сборкой, устройством, состоянием режимов, настройками, списками и всеми журналами (включая предыдущие ротированные копии `*.old`). Журналы ротируются автоматически, а подбор стратегий больше не стирает предыдущий `tester.log`.

### Гибридная маршрутизация sing-box (если зарубежный googlevideo/YouTube или Telegram DC режется по IP)

В некоторых сетях (пример — Пушкино/Московская область, ТСПУ) часть ресурсов режется не по SNI, а по IP-адресу назначения: зарубежные площадки `googlevideo.com` (`142.251.150–157.*`, `74.125.*`, `173.194.*`, `80.77.175.*`) троттлятся или чернохолятся после TLS handshake, а прямые TCP-подключения к DC1/DC5/DC203 Telegram (`149.154.175.50`, `149.154.171.5`, `91.105.192.100`) сбрасываются. Разрезание TCP (ciadpi/byedpi) тут не помогает: DPI-сигнатура ни при чём, проблема в адресе назначения.

**Почему одного локального GGC может не хватить.** По данным [Flowseal/zapret-discord-youtube #251, комментарий 19621478 (14.11.2026)](https://github.com/Flowseal/zapret-discord-youtube/discussions/251#discussioncomment-19621478) российские кеширующие серверы YouTube (GGC) намеренно сломаны: полноценно помогает только VPN/WARP, а блокировка сломанных hostname через `hosts` даёт лишь частичный эффект. Логи Пушкино это подтверждают: локальный GGC `188.191.127.12/13` отдаёт первые ~1,39 МБ, после чего воспроизведение зависает, а зарубежные IP `googlevideo.com` чернохолятся/троттлятся. Поэтому «локальный GGC напрямую» — быстрый, но не гарантированный вариант; надёжный вариант — увести DNS и весь video plane YouTube/Google во внешний прокси. Если внешнего прокси нет, а Telegram DC всё ещё сбрасываются, в README [tg-ws-proxy](https://github.com/Flowseal/tg-ws-proxy) есть резервный Cloudflare-прокси (CF proxy) — но он закрывает только Telegram, для YouTube всё равно нужен внешний прокси/VPN-outbound.

**Общий принцип.** Если один и тот же домен/SNI на одних IP работает через Zapret (локальный кеш/GGC, другой CDN), а на других IP режется по адресу или после handshake, либо если сервис вообще подключается по IP без SNI (Telegram DC), нужные CIDR/домены отправляются в отдельный внешний outbound `proxy-external`, а остальное остаётся как было: частные адреса — `direct`, домены из `zapret-domains` (Discord, `telegram.org`/WSS `kws*.web.telegram.org`, остальные списки) — через `zapret` (`127.0.0.1:10920`), всё прочее — `direct`. Списки CIDR и доменов — обычные редактируемые массивы в правилах; диапазоны Пушкино ниже — конкретный заполненный шаблон, для другого оператора или сервиса их достаточно заменить или дополнить. Никакое локальное разрезание TCP или правка `hosts` не обходят IP-троттлинг и сломанный GGC: для варианта B (и для Telegram DC в обоих вариантах) нужен внешний прокси/VPN-outbound (Shadowsocks, VLESS, Trojan, SOCKS5; WARP/WireGuard тоже можно подключить как `proxy-external`). Если внешнего прокси нет, остаётся штатный профиль Zapret или вариант A при живом локальном GGC.

**Два готовых профиля (оба — полные конфиги sing-box 1.14+, оба используют один и тот же placeholder `proxy-external`, который надо заменить):**
- **Вариант A — `singbox/hybrid-routing.example.json`** («локальный GGC напрямую + зарубежные CIDR во внешний прокси»). Локальный GGC `188.191.127.0/24` идёт `direct`, зарубежные `googlevideo.com` (пересечение `domain_suffix` + CIDR) и Telegram DC — в `proxy-external`, DNS не меняется. Быстрее и меньше нагрузки на внешний прокси, но помогает, только пока локальный GGC исправен.
- **Вариант B — `singbox/youtube-proxy.example.json`** («рекомендуется для Пушкино и сломанного GGC 2026»). DNS для YouTube/Google-доменов идёт через DoH внутри `proxy-external`, поэтому Google возвращает зарубежные CDN-адреса вместо `188.191.127.x`; весь YouTube/Google video plane (`googlevideo.com`, `youtube.com`, `youtu.be`, `ytimg.com`, `ggpht.com`, `googleapis.com`, `gstatic.com`, `googleusercontent.com` и др.) и Telegram DC идут в `proxy-external`; правила `188.191.127.0/24 → direct` в этом варианте нет. Остальное (Discord, WSS `telegram.org`, прочие списки) — через `zapret`, финал `direct`.

**Вариант A: почему правила именно такие:**
- **Локальный GGC `188.191.127.0/24` — `direct` (только если локальный GGC исправен).** В Пушкино этот префикс отдаёт видео локально и не заблокирован; гонять его через Zapret или внешний прокси медленнее. Правило стоит до `proxy-external` и до `rule_set` `zapret-domains` (в rule-set есть `googlevideo.com`, иначе локальный GGC ушёл бы в Zapret). Если GGC отдаёт первые ~1,39 МБ и зависает (как в логах Пушкино) — используйте вариант B ниже.
- **Зарубежный `googlevideo.com` — `proxy-external`.** В одном правиле `domain_suffix: ["googlevideo.com"]` и зарубежные CIDR: в sing-box условия одного правила складываются по И, поэтому правило срабатывает, только когда и SNI/Host из `sniff` заканчивается на `googlevideo.com`, и IP назначения входит в CIDR. `redirector.googlevideo.com` покрыт этим же `domain_suffix`. `youtube.com`, `ytimg.com`, `ggpht.com`, `googleapis.com` (включая `142.251.145–146.6`) не затрагиваются и остаются в `zapret-domains` → `zapret`. CIDR: `142.251.150.0/23` + `142.251.152.0/23` + `142.251.154.0/23` + `142.251.156.0/23` (это `142.251.150.0–157.255`), `74.125.0.0/16` (покрывает наблюдавшийся `74.125.110.0/24`), `173.194.0.0/16`, `80.77.175.0/24`. `googlevideo.com` на других IP (не из списка) по-прежнему попадает в `zapret` через `rule_set`.
- **Telegram DC1/DC5/DC203 — `proxy-external` по IP.** `149.154.175.50/32`, `149.154.171.5/32`, `91.105.192.100/32` идут отдельным правилом до `rule_set`, потому что прямое TCP-подключение к DC идёт по IP без SNI и в `zapret-domains` не попадает. WSS `kws*.web.telegram.org` использует `149.154.167.220` и домен `telegram.org` — в эти `/32` он не входит и, как раньше, попадает в `zapret-domains` → `zapret`. Если в вашей сети сбрасываются и другие DC (DC2 `149.154.167.51/32`, DC3 `149.154.175.100/32`, DC4 `149.154.167.91/32`), добавьте их в тот же `ip_cidr`; `149.154.167.220/32` не добавляйте — это WSS.
- **DNS и отказы не меняются.** `dns.final = dns-remote` (Quad9 DoH `9.9.9.9`), `route.default_domain_resolver = dns-local`, `strategy = ipv4_only`, `reject` для IPv6, QUIC и UDP/443, `final = direct` — как в текущем профиле. Если `dns-remote` отдаёт для `googlevideo.com` только зарубежные адреса, локальный GGC просто не будет выбран и весь `googlevideo.com` уйдёт в `proxy-external` — это ожидаемо.

**Вариант A — готовый профиль (sing-box 1.14+).** `singbox/hybrid-routing.example.json` — полная копия текущего `singbox/profile.json` (с `http_clients` и удалённым `rule_set`, поэтому нужен sing-box 1.14+) плюс outbound `proxy-external` (заглушка `socks` на `proxy.example.com:1080`) и правила в `route.rules` в таком порядке:

1. `sniff`;
2. `hijack-dns` для DNS;
3. `reject` IPv6, `reject` QUIC, `reject` UDP/443;
4. `ip_is_private` → `direct`;
5. локальный GGC `188.191.127.0/24` → `direct`;
6. Telegram DC `149.154.175.50/32`, `149.154.171.5/32`, `91.105.192.100/32` → `proxy-external`;
7. `domain_suffix: ["googlevideo.com"]` + зарубежные CIDR → `proxy-external`;
8. `rule_set: ["zapret-domains"]` → `zapret`;
9. UDP Discord/STUN `50000:50100`, `19294:19344` → `zapret`;
10. `final: direct`.

Outbound `proxy-external` в примере (заглушка; замените `server`/`server_port` на реальный прокси, при необходимости добавьте `username`/`password`):

```json
{
  "detour": "direct",
  "domain_resolver": "dns-local",
  "server": "proxy.example.com",
  "server_port": 1080,
  "tag": "proxy-external",
  "type": "socks",
  "version": "5"
}
```

**Вариант A — локальный экспортированный профиль (sing-box 1.12+).** В Zapret Lite нажмите «Настройка sing-box → Экспортировать с моими списками», откройте полученный JSON и:

1. В массив `outbounds` добавьте объект `proxy-external` (как выше).
2. В `route.rules` после правила `{"ip_is_private": true, "outbound": "direct"}` и до правила `{"rule_set": ["zapret-domains"], "outbound": "zapret"}` вставьте три правила (порядок в массиве важен):

```json
[
  {
    "ip_cidr": [
      "188.191.127.0/24"
    ],
    "outbound": "direct"
  },
  {
    "ip_cidr": [
      "149.154.175.50/32",
      "149.154.171.5/32",
      "91.105.192.100/32"
    ],
    "outbound": "proxy-external"
  },
  {
    "domain_suffix": [
      "googlevideo.com"
    ],
    "ip_cidr": [
      "142.251.150.0/23",
      "142.251.152.0/23",
      "142.251.154.0/23",
      "142.251.156.0/23",
      "74.125.0.0/16",
      "173.194.0.0/16",
      "80.77.175.0/24"
    ],
    "outbound": "proxy-external"
  }
]
```

Если снова экспортировать профиль из приложения, файл перезапишется — храните отредактированную копию отдельно. Перед импортом проверьте JSON командой `sing-box check -c <файл>.json`.

**Вариант B — `singbox/youtube-proxy.example.json` (рекомендуется при сломанном GGC).** Полная копия `singbox/profile.json` (sing-box 1.14+, `http_clients` и удалённый `rule_set`) с внешним `proxy-external` и такими отличиями:

- **DNS через прокси-выход.** В `dns.servers` добавлен `dns-remote-proxy` — Google Public DNS DoH `8.8.8.8` (`/dns-query`) с `"detour": "proxy-external"`. В `dns.rules` домены YouTube/Google (`ggpht.com`, `googleapis.com`, `googleusercontent.com`, `googlevideo.com`, `gstatic.com`, `wide-youtube.l.google.com`, `yt-video-upload.l.google.com`, `ytimg.com`, `ytimg.l.google.com`, `youtu.be`, `youtube-nocookie.com`, `youtube-ui.l.google.com`, `youtube.com`, `youtubekids.com`) направляются в `dns-remote-proxy`. Запрос уходит через тот же прокси-выход, Google видит зарубежный IP и отдаёт зарубежный CDN вместо сломанного `188.191.127.x`. Для остальных доменов всё как раньше: `dns.final = dns-remote` (Quad9 DoH `9.9.9.9`), `dns-local` — локальный резолвер для `route.default_domain_resolver` и для резолва самого `proxy-external`; `strategy = ipv4_only` сохранён.
- **Маршрутизация.** В `route.rules` нет правила `188.191.127.0/24 → direct`. Порядок: `sniff`; `hijack-dns`; `reject` IPv6, QUIC, UDP/443; `ip_is_private → direct`; Telegram DC `149.154.175.50/32`, `149.154.171.5/32`, `91.105.192.100/32` → `proxy-external`; те же YouTube/Google `domain_suffix` → `proxy-external`; `rule_set: ["zapret-domains"]` → `zapret` (Discord, WSS `telegram.org`, остальные списки); UDP Discord/STUN → `zapret`; `final: direct`. Правило с одним `domain_suffix` (без `ip_cidr`) отправляет в `proxy-external` весь трафик этих доменов на любые IP — включая случай, если приложение возьмёт старый адрес `188.191.127.x` из кеша.
- **Прокси-сервер не попадает в туннель.** У `proxy-external` те же `"detour": "direct"` и `"domain_resolver": "dns-local"`, `auto_detect_interface: true`; сервер прокси резолвится локально (не через `dns-remote-proxy`), его домен не должен входить в список YouTube-доменов. `dns-remote-proxy` соединяется с `8.8.8.8` через `proxy-external`, а не через TUN.
- **Два списка нужно править синхронно.** Список YouTube/Google-доменов продублирован в `dns.rules` и в правиле `route.rules` — если убрать/добавить домен, меняйте оба места. `googleapis.com`, `gstatic.com`, `googleusercontent.com` используются и другими приложениями Google (они уже были в `zapret-domains`); если не хотите гонять их через внешний прокси, уберите эти три домена из обоих списков — они останутся в `zapret-domains → zapret`. Для гарантии, что UI/API/превью YouTube не попадут на битый GGC, оставляйте как минимум `googlevideo.com`, `youtube.com`, `youtu.be`, `youtube-nocookie.com`, `youtubekids.com`, `ytimg.com`, `ggpht.com` и `wide-youtube.l.google.com`, `youtube-ui.l.google.com`, `yt-video-upload.l.google.com`, `ytimg.l.google.com`.
- **После переключения на B** закройте и заново откройте YouTube (или перезапустите приложение): старые закешированные адреса `188.191.127.x` ещё могут жить до истечения DNS TTL.

**Вариант B — локальный экспортированный профиль (sing-box 1.12+).** В экспортированном из Zapret Lite JSON:

1. В `dns.servers` добавьте сервер:

```json
{
  "detour": "proxy-external",
  "path": "/dns-query",
  "server": "8.8.8.8",
  "tag": "dns-remote-proxy",
  "type": "https"
}
```

2. В объект `dns` добавьте массив `rules` (если его нет) с правилом (если другие правила в `dns.rules` уже есть — поставьте это правило первым):

```json
[
  {
    "action": "route",
    "domain_suffix": [
      "ggpht.com",
      "googleapis.com",
      "googleusercontent.com",
      "googlevideo.com",
      "gstatic.com",
      "wide-youtube.l.google.com",
      "yt-video-upload.l.google.com",
      "ytimg.com",
      "ytimg.l.google.com",
      "youtu.be",
      "youtube-nocookie.com",
      "youtube-ui.l.google.com",
      "youtube.com",
      "youtubekids.com"
    ],
    "server": "dns-remote-proxy"
  }
]
```

3. В `outbounds` добавьте `proxy-external` (как в примере выше).
4. В `route.rules` после `{"ip_is_private": true, "outbound": "direct"}` и до `{"rule_set": ["zapret-domains"], "outbound": "zapret"}` вставьте два правила (правило `188.191.127.0/24 → direct` из варианта A не добавляйте):

```json
[
  {
    "ip_cidr": [
      "149.154.175.50/32",
      "149.154.171.5/32",
      "91.105.192.100/32"
    ],
    "outbound": "proxy-external"
  },
  {
    "domain_suffix": [
      "ggpht.com",
      "googleapis.com",
      "googleusercontent.com",
      "googlevideo.com",
      "gstatic.com",
      "wide-youtube.l.google.com",
      "yt-video-upload.l.google.com",
      "ytimg.com",
      "ytimg.l.google.com",
      "youtu.be",
      "youtube-nocookie.com",
      "youtube-ui.l.google.com",
      "youtube.com",
      "youtubekids.com"
    ],
    "outbound": "proxy-external"
  }
]
```

**Как включить профиль A или B.** Скопируйте выбранный JSON (`singbox/hybrid-routing.example.json` или `singbox/youtube-proxy.example.json`) на iPhone (Files/AirDrop), замените в массиве `outbounds` объект `proxy-external` на реальный прокси (варианты ниже), проверьте `sing-box check -c <файл>.json` и импортируйте как новый профиль в sing-box (Profiles → New Profile → Import from file или вставка JSON). В Zapret Lite обход и локальный порт Zapret (`127.0.0.1:10920…10923`) должны быть запущены — иначе правила `zapret` не работают. Оба примера используют удалённый `rule_set`, поэтому требуют sing-box 1.14+ и сети при первом включении; для sing-box 1.12/1.13 или офлайна используйте локальный экспортированный профиль со сниппетами A/B. Заглушка `proxy.example.com` не заработает без замены.

**Другие варианты `proxy-external`.** Оба профиля (A и B) используют один и тот же placeholder `proxy-external`; все примеры ниже проходят `sing-box check` на 1.12.25 и 1.14.13, подставьте свои сервер, порт и ключи. Если у вас подписка (`vless://`, `ss://`), можно импортировать её отдельным профилем и перенести готовый outbound оттуда, сохранив `tag: proxy-external`, `detour: direct` и `domain_resolver: dns-local`.

Shadowsocks:

```json
{
  "detour": "direct",
  "domain_resolver": "dns-local",
  "method": "aes-256-gcm",
  "password": "change-me",
  "server": "proxy.example.com",
  "server_port": 8388,
  "tag": "proxy-external",
  "type": "shadowsocks"
}
```

VLESS (для обычного VLESS без Vision уберите `flow`, при необходимости поправьте `tls`):

```json
{
  "detour": "direct",
  "domain_resolver": "dns-local",
  "flow": "xtls-rprx-vision",
  "server": "proxy.example.com",
  "server_port": 443,
  "tag": "proxy-external",
  "tls": {
    "enabled": true,
    "server_name": "proxy.example.com",
    "utls": {
      "enabled": true,
      "fingerprint": "chrome"
    }
  },
  "type": "vless",
  "uuid": "00000000-0000-4000-8000-000000000000"
}
```

SOCKS5 с авторизацией:

```json
{
  "detour": "direct",
  "domain_resolver": "dns-local",
  "password": "change-me",
  "server": "proxy.example.com",
  "server_port": 1080,
  "tag": "proxy-external",
  "type": "socks",
  "username": "user",
  "version": "5"
}
```

Trojan:

```json
{
  "detour": "direct",
  "domain_resolver": "dns-local",
  "password": "change-me",
  "server": "proxy.example.com",
  "server_port": 443,
  "tag": "proxy-external",
  "tls": {
    "enabled": true,
    "server_name": "proxy.example.com"
  },
  "type": "trojan"
}
```

**Чтобы не было циклов и `operation not permitted` на iOS:**
- у `proxy-external` должны быть `"detour": "direct"` и `"domain_resolver": "dns-local"` (как в примерах): соединение к самому прокси идёт через `direct`, а имя сервера прокси резолвится локальным резолвером, не через туннель;
- в `route` остаются `"auto_detect_interface": true`, `"default_domain_resolver": "dns-local"`, `"final": "direct"`; не делайте `proxy-external` финальным и не ставьте ему `detour` на самого себя или на outbound, который ходит через этот же туннель;
- частные адреса (`ip_is_private`) идут `direct` до правил прокси (в варианте A также локальный GGC `188.191.127.0/24`); адрес/домен прокси-сервера не должен попадать под правила `proxy-external` — он резолвится через `dns-local` и соединяется через `direct`;
- в варианте B `dns-remote-proxy` ходит через `proxy-external` (`"detour": "proxy-external"`), а сам `proxy-external` — через `direct` и `dns-local`: петли нет. Не меняйте `detour` у `dns-remote-proxy` на `direct`/`zapret` (иначе Google снова увидит российский IP и вернёт битый GGC) и не добавляйте домен прокси-сервера в список YouTube-доменов;
- в варианте A не отправляйте в `proxy-external` широкие домены (`youtube.com`, `googleapis.com`, `google.com` и т.п.): только пересечение `domain_suffix` + `ip_cidr`, иначе через внешний прокси пойдёт лишний трафик, а локальный GGC перестанет использоваться. В варианте B широкие YouTube/Google-домены из списка отправляются в `proxy-external` намеренно; `google.com` целиком в список не входит.

**Шаблон для другого оператора или сервиса.** Диапазоны Пушкино выше — просто заполненный пример; правила копируются и заменяются:

1. Найдите проблемные IP: временно включите `"log": {"level": "info"}` или посмотрите журнал соединений в приложении — для одного и того же SNI/домена видно, какие IP работают через Zapret, а какие висят или рвутся после handshake; для трафика без SNI (Telegram, игры) — какие IP сбрасываются при прямом подключении.
2. Сверните адреса в минимальные CIDR (например, `python3 -c "import ipaddress; print(list(ipaddress.summarize_address_range(ipaddress.IPv4Address('198.51.100.0'), ipaddress.IPv4Address('198.51.100.255'))))"` или `ipcalc`).
3. Добавьте правила в `route.rules` после `ip_is_private` и до `rule_set: ["zapret-domains"]`. Если у сервиса есть локальный кеш/незаблокированный префикс (как GGC у `googlevideo.com`), правило `direct` по этому CIDR должно стоять до правила `proxy-external`.

Шаблон (CIDR — учебные заглушки RFC 5737, замените на свои):

```json
[
  {
    "ip_cidr": [
      "192.0.2.0/24"
    ],
    "outbound": "direct"
  },
  {
    "ip_cidr": [
      "198.51.100.10/32",
      "198.51.100.11/32"
    ],
    "outbound": "proxy-external"
  },
  {
    "domain_suffix": [
      "blocked-service.example"
    ],
    "ip_cidr": [
      "203.0.113.0/25",
      "198.51.100.128/25"
    ],
    "outbound": "proxy-external"
  }
]
```

- Первое правило — локальный кеш/незаблокированный префикс сервиса (аналог `188.191.127.0/24`), ставится до правил `proxy-external` и до `zapret-domains`. Если кеш сломан (как GGC в Пушкино), `direct`-правило для него не добавляйте: весь домен уходит в `proxy-external` (вариант B).
- Второе — сервис, который режется по IP целиком, без SNI (аналог Telegram DC): только `ip_cidr`.
- Третье — тот же домен работает на одних IP и режется на других (аналог зарубежного `googlevideo.com`): пересечение `domain_suffix` + `ip_cidr`.
- Если проблема только в SNI/DPI и повторяется на всех IP — это обычный случай `zapret-domains`, внешний прокси не нужен.

Проверка перед импортом: `sing-box check -c singbox/hybrid-routing.example.json` и `sing-box check -c singbox/youtube-proxy.example.json` (и `sing-box check -c <ваш-профиль>.json` для отредактированного локального профиля). `check` не подключается к сети, поэтому заглушка `proxy.example.com` проходит проверку; не забудьте заменить её на реальный прокси до включения профиля. Оба полных профиля проверены на 1.14.13, фрагменты для локального профиля (варианты A и B, включая `dns.rules` и `dns-remote-proxy` с `detour`) и альтернативные outbound — на 1.12.25 и 1.14.13.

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
- **Автоподбор при блокировке** (`--auto=torst,ssl_err` + `--tls-timeout 3:1:16384`). Если соединение сброшено, повисло или ServerHello не пришёл, запасные приёмы пробуются уже после первой 3-секундной паузы (клиент ещё не успевает закрыть запрос); таймер не срабатывает на первом же частичном TLS-рекорде и отключается после 16 КБ, поэтому не рвёт установившиеся видео YouTube и WSS-соединения. Удачный вариант запоминается для IP.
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
