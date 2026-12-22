# ЛР 5. Защищённый REST API на основе OAuth 2.0 + PKCE и JWT

Реализация лабораторной работы на **Python**: два независимых приложения **FastAPI**
(Authorization Server и Resource Server), настройки через **Pydantic Settings + `.env`**,
клиент на **Tkinter**, автоматические интеграционные тесты на **pytest**.

Индивидуальный вариант — информационная система **«Заказы и каталог товаров»**:
пользователи работают с товарами и заказами, роли разграничивают операции,
владелец заказа проверяется в бизнес-логике.

---

## 1. Цель и архитектура

**Цель:** разработать распределённое приложение из сервера авторизации и сервера ресурсов,
обеспечивающее защищённый доступ к REST API по протоколу OAuth 2.0 (Authorization Code Flow
with PKCE) с использованием подписанных JWT.

```
┌──────────────────────────┐  1. /oauth2/authorize (PKCE S256)   ┌──────────────────────────────┐
│  Клиент                  │ ──────────────────────────────────► │  Authorization Server        │
│  • Tkinter-приложение    │  2. вход, согласие пользователя     │  FastAPI :9000               │
│  • Postman               │ ◄────────────────────────────────── │  • /oauth2/authorize         │
│  • браузер для логина    │  3. redirect_uri?code=...&state=... │  • /oauth2/token             │
└────────────┬─────────────┘                                     │  • /oauth2/jwks              │
             │                                                   │  • /.well-known/*            │
             │ 4. POST /oauth2/token (code + code_verifier)      │  • /userinfo                 │
             │    ◄──────────── Access Token JWT (RS256) ─────── │  • SQLite auth.db            │
             │                                                   │  • PKCS#12 RSA-ключ          │
             │ 5. Authorization: Bearer <access_token>           └──────────────────────────────┘
             ▼                                                               │ JWKS (открытый ключ)
┌──────────────────────────┐  6. проверка подписи, exp, iss, aud, ролей     │
│  Resource Server         │ ◄──────────────────────────────────────────────┘
│  FastAPI :8081           │
│  • /api/public/*         │  без токена
│  • /api/user/profile     │  любая роль + scope api.read
│  • /api/products, /orders│  бизнес-объекты, проверка владельца
│  • /api/manager/reports  │  MANAGER, ADMIN
│  • /api/admin/users      │  ADMIN
│  • SQLite resource.db    │  отдельная БД бизнес-данных
└──────────────────────────┘
```

Серверы самостоятельны: разные порты, разные процессы, разные SQLite-базы, общая только
криптография через JWKS. Authorization Server выдаёт токены, но не выполняет бизнес-операции;
Resource Server проверяет токен и решает, разрешена ли операция.

### Технологический стек

| Компонент | Назначение |
|---|---|
| Python 3.12, FastAPI, Uvicorn | HTTP-серверы и REST API |
| Pydantic v2, Pydantic Settings | схемы запросов/ответов, конфигурация из `.env` |
| PyJWT + cryptography | подпись и проверка JWT (RS256), RSA-ключи, PKCS#12 |
| bcrypt | хеширование паролей пользователей |
| SQLAlchemy + SQLite | независимые БД Authorization Server и Resource Server |
| Jinja2 + SessionMiddleware | HTML-формы входа и согласия, подписанная сессия браузера |
| Tkinter (stdlib) | настольный клиент OAuth 2.0 + PKCE |
| pytest + httpx | функциональные и негативные интеграционные тесты |

---

## 2. Структура проекта

```
lab5/
├── authorization_server/          # Authorization Server (порт 9000)
│   ├── main.py                    # приложение FastAPI, SessionMiddleware, lifespan
│   ├── config.py                  # Pydantic Settings (AUTH_*)
│   ├── database.py, models.py     # SQLite: users, authorization_codes
│   ├── seed.py                    # admin / manager / user с bcrypt-хешами
│   ├── security.py                # bcrypt, PKCE S256, хеш кода авторизации
│   ├── keys.py                    # RSA-ключ в PKCS#12, публичный JWK
│   ├── tokens.py                  # формирование Access/ID Token (RS256)
│   ├── csrf.py                    # CSRF-токен для HTML-форм
│   ├── auth_routes.py             # /login, /logout, /
│   ├── oauth_routes.py            # /oauth2/*, /.well-known/*, /userinfo
│   ├── oauth_logic.py             # валидация authorize, consent, выдача кода
│   ├── schemas.py                 # Pydantic-модели метаданных/JWKS/UserInfo
│   ├── templates/                 # login.html, consent.html, error.html, ...
│   ├── .env / .env.example        # настройки (AUTH_*)
│   └── keys/                      # создаётся при первом запуске (в .gitignore)
├── resource_server/               # Resource Server (порт 8081)
│   ├── main.py                    # приложение FastAPI, подключение роутеров
│   ├── config.py                  # Pydantic Settings (RESOURCE_*)
│   ├── database.py, models.py     # SQLite: products, orders, users (профили)
│   ├── seed.py                    # профили, товары, демо-заказы
│   ├── schemas.py                 # Pydantic-схемы API
│   ├── security.py                # JWT Verifier: discovery, JWKS-кэш, проверка
│   ├── dependencies.py            # Principal, authorities, роли, scope api.read
│   ├── services.py                # бизнес-логика товаров/заказов, владелец
│   ├── routers/                   # public, user, products, orders, manager, admin
│   └── .env / .env.example        # настройки (RESOURCE_*)
├── client/
│   ├── oauth.py                   # PKCE, loopback callback, обмен кода, HTTP-клиент
│   └── tkinter_client.py          # GUI-клиент (Tkinter)
├── tests/                         # интеграционные тесты (24 теста)
├── postman/
│   └── Lab5_OAuth.postman_collection.json
├── run_servers.py                 # запуск обоих серверов одной командой
├── requirements.txt
└── README.md
```

---

## 3. Быстрый запуск

Все команды выполняются из корня проекта (`D:\учеба\защит\lab5`).

### 3.1. Установка зависимостей

```powershell
python -m pip install -r requirements.txt
```

### 3.2. Настройки `.env`

Файлы `authorization_server/.env` и `resource_server/.env` уже созданы для учебного запуска
(в них демонстрационные пароли и учебные секреты). Для чистой настройки скопируйте
`.env.example` в `.env` и замените `AUTH_SESSION_SECRET`, `AUTH_KEYSTORE_PASSWORD` на длинные
случайные значения.

> `.env`, `*.p12`, `*.db` добавлены в `.gitignore`. В отчёт и репозиторий нельзя помещать
> действующие пароли, закрытые ключи и реальные JWT.

Ключевые параметры Authorization Server:

| Переменная | Значение по умолчанию | Назначение |
|---|---|---|
| `AUTH_PORT` | `9000` | порт Authorization Server |
| `AUTH_ISSUER` | `http://127.0.0.1:9000` | значение `iss` в токенах и метаданных |
| `AUTH_CLIENT_ID` | `university-client` | публичный OAuth-клиент |
| `AUTH_REDIRECT_URIS` | `https://oauth.pstmn.io/v1/callback,http://127.0.0.1:8765/callback` | callback Postman и Tkinter-клиента |
| `AUTH_ALLOWED_SCOPES` | `openid,profile,api.read` | разрешённые scope |
| `AUTH_RESOURCE_AUDIENCE` | `resource-server` | значение `aud` Access Token |
| `AUTH_ACCESS_TOKEN_TTL_MINUTES` | `10` | время жизни Access Token |
| `AUTH_KEYSTORE_PATH` | `authorization_server/keys/auth_signing_key.p12` | PKCS#12 с RSA-ключом |
| `AUTH_KEY_ID` | `lab5-auth-signing-key-1` | `kid` ключа в JWT и JWKS |

Resource Server: `RESOURCE_PORT=8081`, `RESOURCE_ISSUER=http://127.0.0.1:9000`,
`RESOURCE_AUDIENCE=resource-server`, `RESOURCE_REQUIRED_SCOPE=api.read`.

> `AUTH_ISSUER` и `RESOURCE_ISSUER` должны совпадать посимвольно. Если меняете
> `127.0.0.1` на `localhost`, поменяйте в обоих `.env` и в настройках Postman/Tkinter.

### 3.3. Запуск серверов

Вариант 1 — два терминала (как в отчёте):

```powershell
# Терминал 1 — Authorization Server (порт 9000)
python -m uvicorn authorization_server.main:app --host 127.0.0.1 --port 9000

# Терминал 2 — Resource Server (порт 8081)
python -m uvicorn resource_server.main:app --host 127.0.0.1 --port 8081
```

Вариант 2 — одной командой:

```powershell
python run_servers.py
```

При первом запуске автоматически:
1. создаются `authorization_server/auth.db` и `resource_server/resource.db`;
2. генерируется RSA-ключ 2048 бит и сохраняется в
   `authorization_server/keys/auth_signing_key.p12` (зашифрован паролем из `.env`);
   при следующих запусках ключ загружается из PKCS#12, поэтому выданные токены
   остаются действительными после перезапуска;
3. создаются пользователи `admin`, `manager`, `user` (пароли — только bcrypt-хеши),
   профили в доменной БД, товары и два демонстрационных заказа.

Проверка:

```powershell
curl.exe http://127.0.0.1:9000/health
curl.exe http://127.0.0.1:8081/health
```

### 3.4. Запуск Tkinter-клиента

```powershell
python client/tkinter_client.py
```

### 3.5. Автоматические тесты

```powershell
python -m pytest -q
```

Тесты сами поднимают оба сервера на свободных портах с временными БД и ключом,
проверяют полный OAuth-поток, роли, владение заказами и негативные JWT-сценарии.
Ожидаемый результат: **24 passed**.

---

## 4. Пользователи и роли

Пароли в БД хранятся только как bcrypt-хеши (соль генерируется bcrypt).

| Логин | Пароль (учебный) | Роль | Полномочия |
|---|---|---|---|
| `admin` | `AdminPass123!` | `ADMIN` | всё, что могут MANAGER/USER; управление пользователями (просмотр, блокировка/разблокировка); управление товарами и заказами |
| `manager` | `ManagerPass123!` | `MANAGER` | просмотр и обработка всех заказов (смена статуса); создание/изменение/удаление товаров; отчёт; создание собственных заказов |
| `user` | `UserPass123!` | `USER` | просмотр каталога; создание заказов; просмотр и отмена **только своих** заказов; отмена заказа восстанавливает остаток товара |

Проверка владельца выполняется в `resource_server/services.py`:
`get_order_for_principal()` разрешает доступ к заказу только владельцу
(`owner_username == sub`) или ролям `ADMIN`/`MANAGER`; остальным — `403 Forbidden`.
Даже при наличии роли `USER` и валидного токена чужой заказ недоступен.

---

## 5. Authorization Server (порт 9000)

### 5.1. OAuth-клиент

| Параметр | Значение |
|---|---|
| Client ID | `university-client` |
| Тип | Public client (без `client_secret`, `token_endpoint_auth_methods_supported = none`) |
| Grant Type | `authorization_code` |
| Redirect URI | `https://oauth.pstmn.io/v1/callback`, `http://127.0.0.1:8765/callback` |
| Scopes | `openid`, `profile`, `api.read` |
| PKCE | обязателен, только `S256` (`code_challenge` проверяется по формату) |
| Согласие пользователя | включено (страница `/oauth2/consent`) |

### 5.2. Endpoints

| Endpoint | Назначение |
|---|---|
| `GET /oauth2/authorize` | запрос авторизации: проверка клиента, redirect_uri, scope, PKCE; форма входа; форма согласия; выдача кода |
| `POST /login` | аутентификация пользователя (BCrypt), CSRF-защита, создание подписанной сессии |
| `POST /oauth2/consent` | подтверждение/отклонение запрошенных полномочий |
| `POST /oauth2/token` | обмен `code` + `code_verifier` на Access Token (и ID Token при `openid`) |
| `GET /oauth2/jwks` | публикация открытого RSA-ключа в формате JWK Set |
| `GET /.well-known/oauth-authorization-server` | метаданные OAuth 2.0 (RFC 8414) |
| `GET /.well-known/openid-configuration` | метаданные OpenID Connect |
| `GET /userinfo` | данные профиля по Access Token (требуется scope `openid`) |
| `GET /logout` | очистка сессии браузера |
| `GET /docs`, `GET /health` | Swagger UI и проверка доступности |

### 5.3. Authorization Code Flow with PKCE

1. Клиент генерирует `code_verifier` (43–128 символов) и
   `code_challenge = BASE64URL(SHA256(code_verifier))`, `state`, `nonce`.
2. Браузер открывает `/oauth2/authorize?response_type=code&client_id=university-client
   &redirect_uri=...&scope=openid profile api.read&state=...&code_challenge=...&code_challenge_method=S256`.
3. Сервер проверяет `client_id`, точное совпадение `redirect_uri`, `scope`, наличие PKCE `S256`.
4. Если пользователь не вошёл — показывает форму входа. После входа — форму согласия.
5. При согласии выпускается одноразовый код (в БД хранится только SHA-256 хеш кода,
   срок жизни 120 с) и возвращается redirect: `redirect_uri?code=...&state=...`.
6. Клиент отправляет на `/oauth2/token`: `grant_type=authorization_code`, `client_id`, `code`,
   `redirect_uri`, `code_verifier`. Сервер проверяет PKCE, срок и одноразовость кода,
   помечает код использованным и возвращает токены.
7. Ответы token endpoint содержат `Cache-Control: no-store`, `Pragma: no-cache`.

Ошибки authorize возвращаются redirect-ом с `error`, `error_description`, `state`
(кроме неизвестного `client_id` или незарегистрированного `redirect_uri` — для них
выводится HTML-страница с HTTP 400, чтобы не перенаправлять пользователя на чужой адрес).
Ошибки token endpoint возвращаются JSON `{"error": "...", "error_description": "..."}`.

### 5.4. Ключи и подпись JWT

* RSA-пара 2048 бит генерируется при первом запуске и сохраняется в PKCS#12
  (`auth_signing_key.p12`) с шифрованием паролем из `AUTH_KEYSTORE_PASSWORD`.
* Подпись Access/ID Token: `RS256`, заголовок содержит `kid = lab5-auth-signing-key-1`.
* В JWKS публикуются только `kty`, `n`, `e`, `kid`, `use`, `alg` — без закрытых полей.
* Resource Server не имеет доступа к закрытому ключу: он получает открытый ключ
  через метаданные `issuer` → `jwks_uri` → `/oauth2/jwks`.

### 5.5. Структура Access Token

Пример состава claims (не реальный токен):

```json
{
  "iss": "http://127.0.0.1:9000",
  "sub": "manager",
  "aud": "resource-server",
  "client_id": "university-client",
  "scope": "openid profile api.read",
  "roles": ["MANAGER"],
  "jti": "уникальный идентификатор токена",
  "iat": 1790000000,
  "exp": 1790000600
}
```

| Claim | Назначение |
|---|---|
| `iss` | издатель — `AUTH_ISSUER`, сверяется Resource Server |
| `sub` | логин пользователя |
| `aud` | получатель `resource-server`; ID Token имеет `aud = university-client` |
| `client_id` | OAuth-клиент, получивший токен |
| `scope` | выданные полномочия (строка через пробел) |
| `roles` | роли пользователя из `User.role`; переносятся в `ROLE_<role>` на Resource Server |
| `jti`, `iat`, `exp` | идентификатор, время выпуска и истечения (TTL 10 минут) |

ID Token (при scope `openid`) дополнительно содержит `nonce`, `name`,
`preferred_username`, `email`, `roles`, `auth_time`; его `aud` — `client_id`,
поэтому Resource Server не принимает ID Token как Access Token.

---

## 6. Resource Server (порт 8081)

### 6.1. Проверка JWT

Класс `JwtVerifier` (`resource_server/security.py`):

1. читает заголовок JWT и требует `alg = RS256` и допустимый `typ` (`at+jwt`/`JWT`);
   алгоритмы `none`, `HS256` и т. п. отклоняются;
2. находит `kid` в кэше JWKS (TTL 300 с); при неизвестном `kid` однократно обновляет JWKS;
3. адрес JWKS определяется через метаданные Authorization Server
   (`/.well-known/oauth-authorization-server`, резервно `openid-configuration`);
4. проверяет подпись, `exp`, `iat`, `iss`, обязательную `aud = resource-server`
   и обязательные claims `exp, iat, iss, aud, sub, jti`;
5. преобразует `roles` → `ROLE_<role>`, `scope` → `SCOPE_<scope>`
   (аналог `JwtAuthenticationConverter` из Spring);
6. требует scope `api.read` (иначе `403 insufficient_scope`);
7. проверяет, что профиль пользователя существует в доменной БД и активен
   (заблокированный администратором пользователь получает `403`).

Ответы при ошибках:

| Ситуация | HTTP | Признак |
|---|---|---|
| нет заголовка `Authorization` / не Bearer | `401` | `WWW-Authenticate: Bearer` |
| неверная подпись, `alg`, издатель, audience, истёк `exp` | `401` | `WWW-Authenticate: Bearer error="invalid_token"` или `"token_expired"` |
| нет scope `api.read` | `403` | `WWW-Authenticate: Bearer error="insufficient_scope"` |
| нет требуемой роли | `403` | `detail` с перечнем требуемых ролей |
| чужой заказ | `403` | проверка владельца в сервисе |
| пользователь заблокирован | `403` | профиль `is_active = false` |

### 6.2. Endpoints

| Метод и путь | Доступ | Описание |
|---|---|---|
| `GET /api/public/info` | без токена | информация о сервисе |
| `GET /api/public/catalog` | без токена | активные товары |
| `GET /api/user/profile` | любая роль + `api.read` | профиль и claims токена |
| `GET /api/products` | любая роль + `api.read` | список товаров (`?include_inactive=true`) |
| `POST /api/products` | `MANAGER`, `ADMIN` | создать товар |
| `PATCH /api/products/{id}` | `MANAGER`, `ADMIN` | изменить название/описание/цену/остаток/активность |
| `DELETE /api/products/{id}` | `MANAGER`, `ADMIN` | удалить товар |
| `GET /api/orders` | любая роль + `api.read` | USER — только свои заказы; MANAGER/ADMIN — все |
| `POST /api/orders` | любая роль + `api.read` | создать заказ (владелец — `sub` из токена) |
| `GET /api/orders/{id}` | владелец или `MANAGER`/`ADMIN` | получить заказ; чужой — `403` |
| `POST /api/orders/{id}/cancel` | владелец или `MANAGER`/`ADMIN` | отменить заказ в статусе `NEW`/`PROCESSING`, вернуть остаток |
| `PATCH /api/orders/{id}/status` | `MANAGER`, `ADMIN` | сменить статус по допустимой цепочке |
| `GET /api/manager/reports` | `MANAGER`, `ADMIN` | отчёт: количество заказов, суммы по статусам, выручка, товары, пользователи |
| `GET /api/admin/users` | `ADMIN` | список профилей (без паролей) |
| `PATCH /api/admin/users/{username}/status` | `ADMIN` | блокировка/разблокировка пользователя |
| `GET /health` | без токена | проверка доступности |

### 6.3. Бизнес-правила заказов

* Цена берётся из товара на сервере, итог `total = price × quantity` считается на сервере
  (клиент не может подменить сумму).
* При создании заказа остаток товара уменьшается; при нехватке — `409 Conflict`.
* Статусы: `NEW → PROCESSING → SHIPPED → COMPLETED`; из `NEW` и `PROCESSING`
  допустима отмена `CANCELLED`; при отмене остаток возвращается на склад.
* Недопустимый переход или повтор статуса — `409 Conflict`.
* USER не может читать, отменять или менять статус чужого заказа — `403 Forbidden`.
* Администратор не может заблокировать сам себя — `400 Bad Request`.

---

## 7. Tkinter-клиент

Файл `client/tkinter_client.py` (логика OAuth и HTTP — в `client/oauth.py`).

* **Вход:** кнопка «Войти через Authorization Server» запускает Authorization Code Flow
  with PKCE: генерируются `code_verifier`, `code_challenge` (S256), `state`, `nonce`;
  поднимается локальный loopback callback-сервер `http://127.0.0.1:8765/callback`;
  открывается браузер с `/oauth2/authorize`. Пользователь входит и подтверждает доступ,
  браузер перенаправляется на callback с кодом, клиент проверяет `state`, обменивает код
  с `code_verifier` на токены.
* **Хранение секретов:** токены хранятся только в оперативной памяти; в журнал
  выводятся claims и маскированные сведения, а не сырые JWT.
* **Смена пользователя:** флажок `prompt=login` заставляет Authorization Server заново
  показать форму входа, даже если в браузере осталась сессия.
* **Вкладка «Профиль и API»:** публичные endpoints, `/api/user/profile`,
  `/api/manager/reports`, `/api/admin/users`, `/api/products`, просмотр claims Access/ID Token.
* **Вкладка «Товары»:** публичный каталог, список, создание, изменение цены/остатка, удаление.
* **Вкладка «Заказы»:** список, создание, получение по ID, отмена, смена статуса,
  отчёт менеджера, список пользователей, блокировка/разблокировка.
* **Вкладка «Безопасность JWT»:** негативные тесты — запрос без токена; изменённая подпись;
  подмена `roles` на `["ADMIN"]` без пересоздания подписи; изменённый `exp`; `alg=none`.
  Ожидаемый ответ каждого теста — `401`, клиент сам сравнивает фактический статус
  с ожидаемым и пишет «Тест пройден».
* В шапке отображаются пользователь, роли, scope и обратный отсчёт до истечения токена.
* Справа — журнал запросов/ответов с цветовой подсветкой статусов.

Настройки клиента можно переопределить переменными окружения:
`AUTH_BASE_URL`, `RESOURCE_BASE_URL`, `OAUTH_CLIENT_ID`, `OAUTH_REDIRECT_URI`, `OAUTH_SCOPE`.

---

## 8. Проверка через Postman

1. Импортируйте `postman/Lab5_OAuth.postman_collection.json` (или настройте запрос вручную).
2. В корне коллекции откройте **Authorization → OAuth 2.0**:

| Параметр | Значение |
|---|---|
| Grant Type | `Authorization Code (With PKCE)` |
| Callback URL | `https://oauth.pstmn.io/v1/callback` |
| Auth URL | `http://127.0.0.1:9000/oauth2/authorize` |
| Access Token URL | `http://127.0.0.1:9000/oauth2/token` |
| Client ID | `university-client` |
| Client Secret | не указывается (пусто) |
| Code Challenge Method | `SHA-256` (S256) |
| Scope | `openid profile api.read` |

3. Нажмите **Get New Access Token**, войдите одним из пользователей
   (`admin` / `manager` / `user`), подтвердите согласие, нажмите **Use Token**.
4. Отправляйте запросы из коллекции. Для смены роли получите новый токен,
   выйдя из сессии Authorization Server (`http://127.0.0.1:9000/logout`) или
   используя другой браузер/профиль.
5. Токен передаётся заголовком `Authorization: Bearer <access_token>`.

Примеры ручных запросов:

```powershell
curl.exe http://127.0.0.1:8081/api/public/info

curl.exe -H "Authorization: Bearer <ACCESS_TOKEN>" http://127.0.0.1:8081/api/user/profile
curl.exe -H "Authorization: Bearer <ACCESS_TOKEN>" http://127.0.0.1:8081/api/manager/reports
curl.exe -H "Authorization: Bearer <ACCESS_TOKEN>" http://127.0.0.1:8081/api/admin/users

curl.exe -X POST -H "Authorization: Bearer <ACCESS_TOKEN>" -H "Content-Type: application/json" ^
  -d "{\"product_id\": 1, \"quantity\": 1}" http://127.0.0.1:8081/api/orders
```

Ожидаемые результаты (как в отчёте):

| Запрос | Ожидаемый результат |
|---|---|
| `GET /api/public/info` без токена | `200 OK` |
| `GET /api/user/profile` без токена | `401 Unauthorized` |
| `GET /api/user/profile` с токеном USER | `200 OK` |
| `GET /api/admin/users` с токеном USER или MANAGER | `403 Forbidden` |
| `GET /api/admin/users` с токеном ADMIN | `200 OK` |
| `GET /api/manager/reports` с токеном MANAGER или ADMIN | `200 OK` |
| `GET /api/manager/reports` с токеном USER | `403 Forbidden` |
| `POST /api/products` с токеном USER | `403 Forbidden` |
| `POST /api/products` с токеном MANAGER/ADMIN | `201 Created` |
| `GET /api/orders/{id}` USER для чужого заказа | `403 Forbidden` |
| `PATCH /api/orders/{id}/status` с токеном USER | `403 Forbidden` |

---

## 9. Негативные тесты безопасности

Автотесты (`python -m pytest -q`) проверяют:

| Сценарий | Ожидаемый результат |
|---|---|
| Изменён один символ подписи JWT | `401` (`invalid_token`) |
| Подмена claim `roles` на `["ADMIN"]` без пересоздания подписи | `401` |
| Изменение `exp` без пересоздания подписи | `401` |
| `alg=none` | `401` |
| Токен с истёкшим `exp`, корректно подписанный ключом сервера | `401` (`token_expired`) |
| Токен, подписанный другим RSA-ключом с тем же `kid` | `401` |
| Неверный `iss` или `aud` | `401` |
| Неизвестный `kid` | `401` |
| ID Token вместо Access Token | `401` (не совпадает `aud`) |
| Отсутствует/некорректный `Authorization` | `401` |
| Токен без scope `api.read` | `403 insufficient_scope` |
| Отсутствует требуемая роль | `403` |
| Чужой заказ для USER | `403` |
| Неверный `code_verifier` / повторное использование кода / чужой `redirect_uri` | `400 invalid_grant` |
| Неизвестный `client_id` или незарегистрированный `redirect_uri` | `400` HTML без redirect |
| Отказ пользователя на consent | redirect с `error=access_denied` |
| Неверный пароль / отсутствие CSRF | `401` / `400` |

Важно: декодирование Base64URL-части JWT (то, что делает Tkinter-клиент для отображения
claims) **не является проверкой подписи**. Доверие возникает только после проверки
подписи RS256 открытым ключом из JWKS, `exp`, `iss`, `aud` и обязательных claims.

---

## 10. Соответствие пунктам отчёта

| Пункт отчёта | Где реализовано / что показать |
|---|---|
| Цель и индивидуальный вариант | раздел 1, ИС «Заказы и каталог товаров» |
| Архитектура двух приложений | раздел 1, схема; `authorization_server/`, `resource_server/` |
| Описание Authorization Server | раздел 5, `oauth_routes.py`, `oauth_logic.py`, `keys.py`, `tokens.py` |
| Описание Resource Server | раздел 6, `security.py`, `dependencies.py`, `services.py` |
| Конфигурация OAuth-клиента | раздел 5.1, `.env`, скриншот Postman Authorization |
| Пользователи и роли | раздел 4, `seed.py`, таблица ролей |
| Структура JWT и claims | раздел 5.5; в Tkinter — «Декодировать Access Token» |
| Подпись и проверка токена | разделы 5.4, 6.1; `authorization_server/keys.py`, `resource_server/security.py` |
| Примеры запросов к REST API | раздел 8, коллекция Postman, вкладки Tkinter-клиента |
| Позитивные и негативные тесты | раздел 9, `pytest`, вкладка «Безопасность JWT» |
| Выводы | см. ниже |

Для отчёта снимите скриншоты: запуск обоих серверов; форма входа и согласия Authorization
Server; успешный вход в Tkinter-клиенте; вызовы API под разными ролями (200/401/403);
негативные тесты; вывод `pytest`. Реальные JWT и пароли в отчёт не вставляйте.

### Выводы

В ходе работы разработаны два независимых сервиса: Authorization Server выдаёт токены
по Authorization Code Flow with PKCE и публикует открытый ключ через JWKS, а Resource Server
самостоятельно проверяет подпись, срок действия, издателя, получателя, роли и scope,
а затем применяет проверку владельца бизнес-объекта. Пароли хранятся в виде bcrypt-хешей,
коды авторизации — в виде SHA-256 хешей и одноразово, закрытый RSA-ключ — в зашифрованном
PKCS#12. Негативные тесты подтвердили, что изменение любого символа токена, подмена claims
(`roles`, `exp`), `alg=none`, истёкший токен или токен, подписанный чужим ключом,
приводят к отказу `401`, а недостаток роли, scope или прав на чужой заказ — к `403`.
