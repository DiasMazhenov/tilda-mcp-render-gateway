# Tilda MCP Local · запуск и проверки

Это локальный вариант Tilda MCP для личного MacBook. Он работает отдельно от старого Render-шлюза, через OpenAI Secure MCP Tunnel.

## Пути

- Исходники (копия для разработки): `~/Documents/tilda-mcp-local`
- Рабочая версия: `~/Library/Application Support/TildaMCP Local/server`
- Закрытые данные: `~/Library/Application Support/TildaMCP Local/data`
- Профиль туннеля: `~/Library/Application Support/TildaMCP Local/config/tilda-local.yaml`
- Параметры launchd: `~/Library/LaunchAgents/com.mazhenov.tildamcp.{local,bridge,tunnel}.plist`

Не переносить SQLite, API-ключи, пароль владельца или профиль туннеля в GitHub. Данные и ключи должны оставаться закрытыми (`0600` для файлов, `0700` для каталогов). Старые файлы в Documents оставлены как исходные копии, не используются запущенными launchd-компонентами.

## Локальные адреса и цепочка

- Настройки: [http://localhost:18945/settings](http://localhost:18945/settings), открывать на самом MacBook
- Проверка сервера: `http://127.0.0.1:18945/healthz`
- Готовность туннеля: `http://127.0.0.1:18948/readyz`
- MCP: ChatGPT → Secure Tunnel `tilda-local` → Unix socket → локальный шлюз → Tilda API

Локальная страница управления использует пароль владельца, CSRF и Secure/HttpOnly cookies. Нельзя открывать её на внешнем сетевом интерфейсе. Для `localhost` современные браузеры допускают Secure cookies; использовать `http://localhost:18945/settings`, не заменять его на `127.0.0.1` без отдельного теста. `https://tilda-local.invalid` остаётся техническим внутренним OAuth origin, а не ссылкой для браузера.

## Тесты

Из исходной или рабочей папки выполнить `npm run test:local`.

Команда запускает 8 тестовых файлов с отдельным временным хранилищем и синтетическими токенами:
installer, local-import, local-settings, oauth, password-change, registry, settings, store.

PostgreSQL-тест `postgres.test.mjs` не выполняется. Он требует `@electric-sql/pglite` и нужен старому Render/Neon-контру. Обычная команда `npm test` сохранена для полного набора, когда установлены зависимости. `test:local` не устанавливает пакеты, не меняет реальные подключения, не публикует страницы и не отправляет запросы на изменение Tilda.

При работе с путями, содержащими пробелы, использовать `fileURLToPath(new URL('..', import.meta.url))`, а не `new URL('..', import.meta.url).pathname`. Последнее оставляет `%20` и ломает запуск дочерних тестовых серверов.

## Смена пароля владельца

В авторизованной локальной странице http://localhost:18945/settings появилась форма «Сменить пароль владельца». Введи текущий пароль, новый пароль и повтор. Новый пароль: 10–256 символов, без переноса строки, внешних пробелов и слова REPLACE. Он должен отличаться от текущего.

После успешной смены файл `data/admin-password` атомарно заменяется, права `0600` сохраняются, а все старые сессии администратора перестают проходить проверку. Страница перенаправляет к входу. Выйди из других вкладок и войди с новым паролем. Ключ OAuth-подписи и зашифрованная SQLite остаются прежними, Tilda-подключения не меняются. Старые OAuth-токены MCP при смене пароля не отзываются.

Для смены пароля не используются чат, GitHub, Render и командная строка. Не отправляй пароль в переписку. Изолированный тест `test/password-change.test.mjs` работает с искусственным паролем и отдельным временным файлом, не изменяя реальный пароль владельца.

## Автозапуск и эксплуатация

Три LaunchAgent: `com.mazhenov.tildamcp.local`, `com.mazhenov.tildamcp.bridge` и `com.mazhenov.tildamcp.tunnel`. У всех `RunAtLoad=true`, `KeepAlive.SuccessfulExit=false`. Это проверенная конфигурация, но проверка после полной перезагрузки MacBook ещё не выполнена.

Для диагностики сначала проверить `/healthz`, `/readyz`, затем `list_connections` через Tilda MCP Local. Тесты `test:local` проверяют код, но не заменяют фактический вызов инструментов ChatGPT.

Проверено 1 декабря 2026: два именованных подключения доступны, `management_url` указывает на локальные настройки; все три процесса работают. Реальный интерактивный вход в браузере с паролем владельца отдельно не подтверждён. Перезагрузка MacBook и имитация обрыва интернет-соединения не выполнялись.

## Границы

Не трогать существующий Tilda MCP/Render, RDG и сайты клиентов при проверках. Публикацию, запись и удаление в Tilda выполнять только по отдельному запросу.

## Публикация исходников

Ветка feature/tilda-mcp-local содержит локальный gateway, bridge, тесты и пример профиля туннеля. Ветку нельзя развёртывать в Render. В репозитории отсутствуют закрытая база SQLite, пароли, действующий профиль туннеля и ключи. Самостоятельная установка требует создания собственных закрытых файлов и OpenAI Secure MCP Tunnel.

## Установка из GitHub на новом MacBook

Установщик находится в файле scripts/install-macos.mjs. Он создаёт **отдельный экземпляр** без изменений старого Tilda MCP, SQLite, RDG, Render или сайтов.

**Требования:** macOS, Node.js 24+, npm, Git, официальный исполняемый tunnel-client, собственный заранее зарегистрированный OpenAI Secure MCP Tunnel и отдельный API key в закрытом файле с правами 0600. Установщик не создаёт сам tunnel ID через OpenAI и не получает секреты из чата.

Сначала скачайте ветку на новый MacBook:

~~~bash
git clone --single-branch --branch feature/tilda-mcp-local https://github.com/DiasMazhenov/tilda-mcp-render-gateway.git tilda-mcp-local
cd tilda-mcp-local
~~~

Следующие команды являются шаблоном: замените tunnel ID и абсолютные пути на значения для нового MacBook. В аргументах нет секретов.

~~~bash
node scripts/install-macos.mjs --plan \
  --instance new-tilda-mcp \
  --tunnel-id tunnel_REPLACE_WITH_OWN_ID \
  --tunnel-client /ABSOLUTE/PATH/tunnel-client \
  --api-key-file /ABSOLUTE/PRIVATE/PATH/runtime-api-key \
  --port 18955 --health-port 18958

node scripts/install-macos.mjs --install \
  --instance new-tilda-mcp \
  --tunnel-id tunnel_REPLACE_WITH_OWN_ID \
  --tunnel-client /ABSOLUTE/PATH/tunnel-client \
  --api-key-file /ABSOLUTE/PRIVATE/PATH/runtime-api-key \
  --port 18955 --health-port 18958
~~~

Выполнение можно поручить ChatGPT через отдельный разрешённый инструмент управления новым MacBook, без отправки секретов в чат.

**Режимы:** --plan проверяет систему, права файла ключа, конфликты портов, файлов и других локальных туннелей без изменений. --prepare готовит только новую изолированную папку, без регистрации служб; --target-dir разрешён только для этого режима и синтетических тестов. --install устанавливает только нужные зависимости без lifecycle-скриптов, создаёт закрытое хранилище и три новых LaunchAgent в ~/Library/Application Support/TildaMCP Local Instances/<instance>. После успешного запуска нового шлюза и туннеля сгенерированный пароль владельца копируется в буфер обмена на MacBook и не выводится в лог.

Настройки нового экземпляра по умолчанию будут на http://localhost:18955/settings. Для своего нового туннеля создайте отдельный приватный плагин ChatGPT. Старый плагин переподключать не требуется.

Если файл, порт или идентификатор существующего туннеля уже занят, либо API key совпадает с ключом действующей локальной установки, установщик прекращает работу. Ошибка при установке вызывает откат только созданных им служб и файлов. Действующие установки не изменяются.

Тест: npm run test:local включает изолированную проверку --plan и --prepare на искусственном ключе и поддельном tunnel-client. Этот тест не создаёт реальные launchd-службы. Установка на другом MacBook, регистрация нового туннеля в OpenAI и проверка автозапуска после перезагрузки требуют отдельной практической проверки.
