"""Tkinter-клиент лабораторной работы: OAuth 2.0 Authorization Code + PKCE, JWT, REST API."""

from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timezone
from http import HTTPStatus
import tkinter as tk
from tkinter import messagebox, ttk

try:
    from .oauth import (
        AUTH_BASE_URL,
        CLIENT_ID,
        DEFAULT_SCOPE,
        REDIRECT_URI,
        RESOURCE_BASE_URL,
        OAuthError,
        api_request,
        decode_jwt_claims_unverified,
        decode_jwt_header_unverified,
        format_response_body,
        make_tampered_token,
        perform_login,
    )
except ImportError:  # запуск как отдельного скрипта: python client/tkinter_client.py
    from oauth import (  # type: ignore
        AUTH_BASE_URL,
        CLIENT_ID,
        DEFAULT_SCOPE,
        REDIRECT_URI,
        RESOURCE_BASE_URL,
        OAuthError,
        api_request,
        decode_jwt_claims_unverified,
        decode_jwt_header_unverified,
        format_response_body,
        make_tampered_token,
        perform_login,
    )

ORDER_STATUSES = ["NEW", "PROCESSING", "SHIPPED", "COMPLETED", "CANCELLED"]


class Lab5ClientApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("ЛР 5 — Защищённый REST API (OAuth 2.0 + PKCE + JWT) — Tkinter-клиент")
        self.root.geometry("1360x880")
        self.root.minsize(1100, 740)
        self.root.configure(bg="#f1f5f9")

        self.token_data: dict | None = None
        self.access_token: str | None = None
        self.id_token: str | None = None
        self.claims: dict | None = None
        self.login_in_progress = False

        self._configure_styles()
        self._build_header()
        self._build_main()
        self._tick()

    # ---------- Стили ----------
    def _configure_styles(self) -> None:
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        base = ("Segoe UI", 10)
        style.configure("TFrame", background="#f1f5f9")
        style.configure("TLabel", background="#f1f5f9", foreground="#1e293b", font=base)
        style.configure(
            "TLabelframe",
            background="#f1f5f9",
            bordercolor="#cbd5e1",
            relief="solid",
        )
        style.configure(
            "TLabelframe.Label",
            background="#f1f5f9",
            foreground="#0f172a",
            font=("Segoe UI", 10, "bold"),
        )
        style.configure("TButton", font=base, padding=(10, 6))
        style.configure("Accent.TButton", font=("Segoe UI", 10, "bold"))
        style.configure("TNotebook", background="#f1f5f9", borderwidth=0, tabmargins=(0, 0, 0, 0))
        style.configure("TNotebook.Tab", font=("Segoe UI", 10), padding=(14, 8))
        style.configure("TCheckbutton", background="#f1f5f9", font=base)

    # ---------- Верхняя панель ----------
    def _build_header(self) -> None:
        header = tk.Frame(self.root, bg="#0f172a", padx=18, pady=12)
        header.pack(fill="x")

        left = tk.Frame(header, bg="#0f172a")
        left.pack(side="left", fill="x", expand=True)

        tk.Label(
            left,
            text="Защищённый REST API · OAuth 2.0 Authorization Code + PKCE · JWT",
            font=("Segoe UI", 15, "bold"),
            fg="#ffffff",
            bg="#0f172a",
        ).pack(anchor="w")

        self.status_label = tk.Label(
            left,
            text="Не авторизован",
            font=("Segoe UI", 10),
            fg="#fbbf24",
            bg="#0f172a",
            justify="left",
        )
        self.status_label.pack(anchor="w", pady=(6, 0))

        self.prompt_login_var = tk.BooleanVar(value=True)
        tk.Checkbutton(
            left,
            text="Запрашивать логин заново (prompt=login — удобно для смены роли)",
            variable=self.prompt_login_var,
            bg="#0f172a",
            fg="#cbd5e1",
            activebackground="#0f172a",
            activeforeground="#ffffff",
            selectcolor="#1e293b",
            highlightthickness=0,
            font=("Segoe UI", 9),
        ).pack(anchor="w", pady=(5, 0))

        right = tk.Frame(header, bg="#0f172a")
        right.pack(side="right", anchor="n", padx=(20, 0))

        self.login_button = tk.Button(
            right,
            text="Войти через Authorization Server",
            command=self.on_login,
            bg="#2563eb",
            fg="#ffffff",
            activebackground="#1d4ed8",
            activeforeground="#ffffff",
            disabledforeground="#bfdbfe",
            relief="flat",
            font=("Segoe UI", 10, "bold"),
            padx=16,
            pady=8,
            cursor="hand2",
        )
        self.login_button.pack(fill="x")

        self.logout_button = tk.Button(
            right,
            text="Выйти (очистить токен)",
            command=self.on_logout,
            bg="#334155",
            fg="#e2e8f0",
            activebackground="#475569",
            activeforeground="#ffffff",
            disabledforeground="#64748b",
            relief="flat",
            font=("Segoe UI", 10),
            padx=16,
            pady=7,
            state="disabled",
            cursor="hand2",
        )
        self.logout_button.pack(fill="x", pady=(8, 0))

    # ---------- Основная область ----------
    def _build_main(self) -> None:
        main = ttk.Frame(self.root, padding=12)
        main.pack(fill="both", expand=True)

        paned = ttk.Panedwindow(main, orient="horizontal")
        paned.pack(fill="both", expand=True)

        left = ttk.Frame(paned)
        right = ttk.Frame(paned)
        paned.add(left, weight=5)
        paned.add(right, weight=6)

        self.notebook = ttk.Notebook(left)
        self.notebook.pack(fill="both", expand=True)

        self._build_profile_tab()
        self._build_products_tab()
        self._build_orders_tab()
        self._build_security_tab()

        self._build_log_panel(right)

    def _new_tab(self, title: str) -> ttk.Frame:
        frame = ttk.Frame(self.notebook, padding=12)
        self.notebook.add(frame, text=title)
        frame.columnconfigure(0, weight=1)
        return frame

    def _section(self, parent: ttk.Frame, title: str, row: int) -> ttk.LabelFrame:
        box = ttk.LabelFrame(parent, text=title, padding=12)
        box.grid(row=row, column=0, sticky="ew", pady=(0, 12))
        box.columnconfigure(1, weight=1)
        return box

    def _entry_row(
        self,
        parent: ttk.Frame,
        row: int,
        label: str,
        default: str = "",
        width: int = 26,
    ) -> tk.StringVar:
        ttk.Label(parent, text=label).grid(row=row, column=0, sticky="w", padx=(0, 10), pady=4)
        variable = tk.StringVar(value=default)
        ttk.Entry(parent, textvariable=variable, width=width).grid(
            row=row, column=1, sticky="ew", pady=4
        )
        return variable

    def _button_grid(
        self,
        parent: ttk.LabelFrame,
        buttons: list[tuple[str, object]],
        *,
        columns: int = 2,
        start_row: int = 0,
    ) -> None:
        for index, (text, command) in enumerate(buttons):
            button = ttk.Button(parent, text=text, command=command)
            button.grid(
                row=start_row + index // columns,
                column=index % columns,
                sticky="ew",
                padx=4,
                pady=4,
            )
        for column in range(columns):
            parent.columnconfigure(column, weight=1)

    # ---------- Вкладка «Профиль и API» ----------
    def _build_profile_tab(self) -> None:
        tab = self._new_tab("Профиль и API")

        public = self._section(tab, "Публичные endpoints (доступны без токена)", 0)
        self._button_grid(
            public,
            [
                ("GET /api/public/info", lambda: self.run_api("GET", "/api/public/info", no_auth=True)),
                ("GET /api/public/catalog", lambda: self.run_api("GET", "/api/public/catalog", no_auth=True)),
            ],
        )

        protected = self._section(tab, "Защищённые endpoints (проверка JWT и ролей)", 1)
        self._button_grid(
            protected,
            [
                ("Профиль — GET /api/user/profile (любая роль)", lambda: self.run_api("GET", "/api/user/profile")),
                ("Отчёт менеджера — GET /api/manager/reports (MANAGER/ADMIN)", lambda: self.run_api("GET", "/api/manager/reports")),
                ("Пользователи — GET /api/admin/users (ADMIN)", lambda: self.run_api("GET", "/api/admin/users")),
                ("Каталог — GET /api/products (любая роль)", lambda: self.run_api("GET", "/api/products")),
            ],
        )

        token_box = self._section(tab, "JWT в памяти клиента", 2)
        self._button_grid(
            token_box,
            [
                ("Декодировать Access Token", lambda: self.show_token_claims("access")),
                ("Декодировать ID Token", lambda: self.show_token_claims("id")),
            ],
        )
        ttk.Label(
            token_box,
            text=(
                "Декодирование payload — только для просмотра. Подпись, срок действия,\n"
                "issuer и audience проверяет Resource Server по открытому ключу из JWKS."
            ),
            foreground="#64748b",
            justify="left",
        ).grid(row=1, column=0, columnspan=2, sticky="w", pady=(8, 0))

    # ---------- Вкладка «Товары» ----------
    def _build_products_tab(self) -> None:
        tab = self._new_tab("Товары")

        catalog = self._section(tab, "Просмотр каталога", 0)
        self._button_grid(
            catalog,
            [
                ("Публичный каталог (без токена)", lambda: self.run_api("GET", "/api/public/catalog", no_auth=True)),
                ("Список товаров — GET /api/products", lambda: self.run_api("GET", "/api/products")),
            ],
        )

        create = self._section(tab, "Создать товар (MANAGER / ADMIN)", 1)
        self.product_name_var = self._entry_row(create, 0, "Название", "Тестовый товар")
        self.product_desc_var = self._entry_row(create, 1, "Описание", "Описание товара")
        self.product_price_var = self._entry_row(create, 2, "Цена", "1990.00")
        self.product_stock_var = self._entry_row(create, 3, "Остаток", "10")
        ttk.Button(
            create,
            text="POST /api/products",
            style="Accent.TButton",
            command=self.on_create_product,
        ).grid(row=4, column=0, columnspan=2, sticky="ew", pady=(8, 0))

        edit = self._section(tab, "Изменить / удалить товар (MANAGER / ADMIN)", 2)
        self.product_id_var = self._entry_row(edit, 0, "ID товара", "1")
        self.product_new_price_var = self._entry_row(edit, 1, "Новая цена (пусто — не менять)", "")
        self.product_new_stock_var = self._entry_row(edit, 2, "Новый остаток (пусто — не менять)", "")
        self._button_grid(
            edit,
            [
                ("PATCH /api/products/{id}", self.on_update_product),
                ("DELETE /api/products/{id}", self.on_delete_product),
            ],
            start_row=3,
        )

    # ---------- Вкладка «Заказы» ----------
    def _build_orders_tab(self) -> None:
        tab = self._new_tab("Заказы")

        orders = self._section(tab, "Заказы (USER видит только свои; MANAGER/ADMIN — все)", 0)
        self.order_product_id_var = self._entry_row(orders, 0, "ID товара для нового заказа", "1")
        self.order_quantity_var = self._entry_row(orders, 1, "Количество", "1")
        self._button_grid(
            orders,
            [
                ("Мои / все заказы — GET /api/orders", lambda: self.run_api("GET", "/api/orders")),
                ("Создать заказ — POST /api/orders", self.on_create_order),
            ],
            start_row=2,
        )

        self.order_id_var = self._entry_row(orders, 4, "ID заказа", "1")
        self.order_status_var = tk.StringVar(value="PROCESSING")
        ttk.Label(orders, text="Новый статус").grid(row=5, column=0, sticky="w", padx=(0, 10), pady=4)
        ttk.Combobox(
            orders,
            textvariable=self.order_status_var,
            values=ORDER_STATUSES,
            state="readonly",
            width=24,
        ).grid(row=5, column=1, sticky="ew", pady=4)
        self._button_grid(
            orders,
            [
                ("Получить заказ — GET /api/orders/{id}", self.on_get_order),
                ("Отменить заказ — POST /api/orders/{id}/cancel", self.on_cancel_order),
                ("Изменить статус — PATCH /api/orders/{id}/status (MANAGER/ADMIN)", self.on_update_order_status),
            ],
            columns=2,
            start_row=6,
        )

        mgmt = self._section(tab, "Отчёты и управление пользователями", 1)
        self._button_grid(
            mgmt,
            [
                ("Отчёт менеджера — GET /api/manager/reports", lambda: self.run_api("GET", "/api/manager/reports")),
                ("Пользователи — GET /api/admin/users (ADMIN)", lambda: self.run_api("GET", "/api/admin/users")),
            ],
        )
        self.admin_username_var = self._entry_row(mgmt, 2, "Логин пользователя", "user")
        self.admin_action_var = tk.StringVar(value="Заблокировать")
        ttk.Label(mgmt, text="Действие").grid(row=3, column=0, sticky="w", padx=(0, 10), pady=4)
        ttk.Combobox(
            mgmt,
            textvariable=self.admin_action_var,
            values=["Заблокировать", "Разблокировать"],
            state="readonly",
            width=24,
        ).grid(row=3, column=1, sticky="ew", pady=4)
        ttk.Button(
            mgmt,
            text="PATCH /api/admin/users/{username}/status (ADMIN)",
            command=self.on_change_user_status,
        ).grid(row=4, column=0, columnspan=2, sticky="ew", pady=(8, 0))

    # ---------- Вкладка «Безопасность JWT» ----------
    def _build_security_tab(self) -> None:
        tab = self._new_tab("Безопасность JWT")

        box = self._section(tab, "Негативные тесты (ожидаемый ответ — HTTP 401)", 0)
        ttk.Label(
            box,
            text=(
                "Токен изменяется только в памяти клиента. Сервер должен отказать в доступе,\n"
                "так как нарушается подпись RS256 или обязательные claims (exp, roles, alg)."
            ),
            foreground="#64748b",
            justify="left",
        ).grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 10))

        tests = [
            ("Запрос без токена", "no_token"),
            ("Изменить один символ в подписи", "signature"),
            ("Подменить claim roles на [\"ADMIN\"]", "roles"),
            ("Изменить exp на прошедший (подпись не пересоздаётся)", "expired"),
            ("Подменить alg на none", "alg_none"),
        ]
        for index, (label, mode) in enumerate(tests):
            ttk.Button(
                box,
                text=label,
                command=lambda m=mode, l=label: self.run_security_test(m, l),
            ).grid(row=index + 1, column=0, columnspan=2, sticky="ew", pady=4)

        info = self._section(tab, "Что проверяет Resource Server", 1)
        ttk.Label(
            info,
            text=(
                "1. Подпись RS256 открытым ключом из JWKS Authorization Server.\n"
                "2. Срок действия exp и время выпуска iat.\n"
                "3. Издатель iss и получатель aud (resource-server).\n"
                "4. Наличие scope api.read и требуемой роли из claim roles.\n"
                "5. Владельца объекта (для заказов) в бизнес-логике."
            ),
            justify="left",
        ).grid(row=0, column=0, columnspan=2, sticky="w")

    # ---------- Журнал ----------
    def _build_log_panel(self, parent: ttk.Frame) -> None:
        parent.rowconfigure(1, weight=1)
        parent.columnconfigure(0, weight=1)

        top = ttk.Frame(parent)
        top.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 6), padx=(10, 0))
        ttk.Label(
            top,
            text="Журнал запросов и ответов",
            font=("Segoe UI", 11, "bold"),
        ).pack(side="left")
        ttk.Button(top, text="Очистить", command=self.clear_log).pack(side="right")

        self.log_text = tk.Text(
            parent,
            bg="#0f172a",
            fg="#e2e8f0",
            insertbackground="#ffffff",
            font=("Consolas", 10),
            wrap="word",
            state="disabled",
            relief="flat",
            padx=12,
            pady=10,
        )
        scrollbar = ttk.Scrollbar(parent, orient="vertical", command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=scrollbar.set)
        self.log_text.grid(row=1, column=0, sticky="nsew", padx=(10, 0))
        scrollbar.grid(row=1, column=1, sticky="ns")

        self.log_text.tag_configure("title", foreground="#38bdf8", font=("Consolas", 10, "bold"))
        self.log_text.tag_configure("info", foreground="#e2e8f0")
        self.log_text.tag_configure("ok", foreground="#4ade80")
        self.log_text.tag_configure("client", foreground="#93c5fd")
        self.log_text.tag_configure("warning", foreground="#fbbf24")
        self.log_text.tag_configure("error", foreground="#f87171")

    def _append_log(self, message: str, tag: str = "info") -> None:
        timestamp = datetime.now().strftime("%H:%M:%S")
        self.log_text.configure(state="normal")
        self.log_text.insert("end", f"[{timestamp}] {message}\n\n", tag)
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def _log_async(self, message: str, tag: str = "info") -> None:
        self.root.after(0, self._append_log, message, tag)

    def clear_log(self) -> None:
        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", "end")
        self.log_text.configure(state="disabled")

    # ---------- Аутентификация ----------
    def on_login(self) -> None:
        if self.login_in_progress:
            return
        self.login_in_progress = True
        self.login_button.config(state="disabled", text="Ожидание входа в браузере...")
        self._append_log(
            "Старт Authorization Code Flow with PKCE.\n"
            f"Authorization Server: {AUTH_BASE_URL}\n"
            f"client_id: {CLIENT_ID}, redirect_uri: {REDIRECT_URI}\n"
            f"scope: {DEFAULT_SCOPE}, prompt=login: {self.prompt_login_var.get()}",
            "title",
        )

        prompt_login = bool(self.prompt_login_var.get())

        def worker() -> None:
            try:
                data = perform_login(
                    scope=DEFAULT_SCOPE,
                    prompt_login=prompt_login,
                    on_status=lambda message: self._log_async(message, "info"),
                )
            except Exception as exc:  # noqa: BLE001
                self.root.after(0, self._on_login_failed, str(exc))
            else:
                self.root.after(0, self._on_login_success, data)

        threading.Thread(target=worker, daemon=True).start()

    def _on_login_failed(self, message: str) -> None:
        self.login_in_progress = False
        self.login_button.config(state="normal", text="Войти через Authorization Server")
        self._append_log(f"Ошибка входа: {message}", "error")
        messagebox.showerror("Ошибка входа", message)

    def _on_login_success(self, data: dict) -> None:
        self.login_in_progress = False
        self.token_data = data
        self.access_token = data.get("access_token")
        self.id_token = data.get("id_token")
        try:
            self.claims = decode_jwt_claims_unverified(self.access_token or "")
        except ValueError:
            self.claims = None

        self.login_button.config(state="normal", text="Войти заново (другой пользователь)")
        self.logout_button.config(state="normal")

        self._append_log("Аутентификация успешна. Access Token сохранён в памяти клиента.", "ok")
        if self.claims:
            summary = {
                key: self.claims.get(key)
                for key in ("sub", "roles", "scope", "iss", "aud", "client_id", "jti", "iat", "exp")
                if key in self.claims
            }
            summary["exp_utc"] = self._format_utc(self.claims.get("exp"))
            self._append_log(
                "Claims Access Token (декодирование без проверки подписи):\n"
                + json.dumps(summary, ensure_ascii=False, indent=2),
                "info",
            )
        if self.id_token:
            try:
                id_claims = decode_jwt_claims_unverified(self.id_token)
                self._append_log(
                    "Claims ID Token (OIDC):\n"
                    + json.dumps(
                        {
                            key: id_claims.get(key)
                            for key in ("sub", "aud", "name", "preferred_username", "email", "nonce", "exp")
                            if key in id_claims
                        },
                        ensure_ascii=False,
                        indent=2,
                    ),
                    "info",
                )
            except ValueError:
                pass
        self._append_log(
            "Значения токенов в журнал не выводятся. Сырой токен хранится только в памяти.",
            "info",
        )
        self._refresh_status()

    def on_logout(self) -> None:
        if self.login_in_progress:
            return
        self.token_data = None
        self.access_token = None
        self.id_token = None
        self.claims = None
        self.login_button.config(state="normal", text="Войти через Authorization Server")
        self.logout_button.config(state="disabled")
        self._append_log(
            "Выход: Access Token и ID Token удалены из памяти клиента. "
            "Сессия браузера на Authorization Server закрывается отдельно (/logout).",
            "warning",
        )
        self._refresh_status()

    def _refresh_status(self) -> None:
        if not self.access_token or not self.claims:
            self.status_label.config(
                text="Не авторизован — нажмите «Войти через Authorization Server»",
                fg="#fbbf24",
            )
            return
        remaining = int(self.claims.get("exp", 0) - time.time())
        roles = ", ".join(self.claims.get("roles", [])) or "—"
        if remaining > 0:
            ttl = f"до истечения {remaining // 60:02d}:{remaining % 60:02d}"
            color = "#4ade80"
        else:
            ttl = "срок действия истёк — войдите заново"
            color = "#f87171"
        self.status_label.config(
            text=(
                f"Пользователь: {self.claims.get('sub', '?')}   |   Роли: {roles}   |   "
                f"Scope: {self.claims.get('scope', '—')}   |   {ttl}"
            ),
            fg=color,
        )

    def _tick(self) -> None:
        try:
            self._refresh_status()
        finally:
            self.root.after(1000, self._tick)

    # ---------- Просмотр JWT ----------
    def show_token_claims(self, kind: str) -> None:
        token = self.access_token if kind == "access" else self.id_token
        title = "Access Token" if kind == "access" else "ID Token"
        if not token:
            self._append_log(f"{title} отсутствует — сначала выполните вход.", "warning")
            return
        try:
            header = decode_jwt_header_unverified(token)
            claims = decode_jwt_claims_unverified(token)
        except ValueError as exc:
            self._append_log(f"Не удалось декодировать {title}: {exc}", "error")
            return
        self._append_log(
            f"{title}: заголовок и payload (декодирование без проверки подписи):\n"
            + json.dumps({"header": header, "payload": claims}, ensure_ascii=False, indent=2),
            "info",
        )

    # ---------- Вызовы Resource Server ----------
    def run_api(
        self,
        method: str,
        path: str,
        body: dict | None = None,
        *,
        no_auth: bool = False,
        token_override: str | None = None,
        label: str | None = None,
        expect_status: int | None = None,
    ) -> None:
        if token_override is not None:
            token = token_override
        elif no_auth:
            token = None
        else:
            if not self.access_token:
                self._append_log(
                    f"Пропущен {method} {path}: сначала выполните вход (нет Access Token).",
                    "warning",
                )
                return
            token = self.access_token

        title = label or f"{method} {path}"
        auth_note = "без Authorization" if not token else "Authorization: Bearer <token>"
        body_note = f"\nbody: {json.dumps(body, ensure_ascii=False)}" if body is not None else ""
        self._append_log(f"→ {method} {path} [{auth_note}]{body_note}", "client")

        def worker() -> None:
            try:
                response = api_request(method, path, token=token, json_body=body)
            except Exception as exc:  # noqa: BLE001
                self._log_async(f"Ошибка сети: {exc}", "error")
                return
            self.root.after(0, self._handle_response, title, response, expect_status)

        threading.Thread(target=worker, daemon=True).start()

    def _handle_response(self, title: str, response, expect_status: int | None) -> None:
        try:
            phrase = HTTPStatus(response.status_code).phrase
        except ValueError:
            phrase = ""
        is_success = 200 <= response.status_code < 300
        if is_success:
            tag = "ok"
        elif response.status_code in (401, 403):
            tag = "error"
        else:
            tag = "warning"

        self._append_log(f"← {title}: HTTP {response.status_code} {phrase}", tag)
        self._append_log(format_response_body(response.body), "info" if is_success else "error")
        if expect_status is not None:
            if response.status_code == expect_status:
                self._append_log(
                    f"Тест пройден: получен ожидаемый HTTP {expect_status}.", "ok"
                )
            else:
                self._append_log(
                    f"Тест не пройден: ожидался HTTP {expect_status}, получен {response.status_code}.",
                    "error",
                )

    # ---------- Операции с товарами ----------
    def _warn(self, message: str) -> None:
        messagebox.showwarning("Проверка ввода", message)

    def _parse_int(self, value: str, field_name: str) -> int:
        try:
            return int(value.strip())
        except ValueError as exc:
            raise ValueError(f"Поле «{field_name}» должно быть целым числом") from exc

    def on_create_product(self) -> None:
        name = self.product_name_var.get().strip()
        description = self.product_desc_var.get().strip()
        price = self.product_price_var.get().strip()
        stock_text = self.product_stock_var.get().strip()
        if not name or not price or not stock_text:
            self._warn("Заполните название, цену и остаток.")
            return
        try:
            stock = self._parse_int(stock_text, "Остаток")
        except ValueError as exc:
            self._warn(str(exc))
            return
        payload = {
            "name": name,
            "description": description,
            "price": price,
            "stock": stock,
        }
        self.run_api("POST", "/api/products", payload)

    def on_update_product(self) -> None:
        try:
            product_id = self._parse_int(self.product_id_var.get(), "ID товара")
        except ValueError as exc:
            self._warn(str(exc))
            return
        payload: dict = {}
        price = self.product_new_price_var.get().strip()
        stock_text = self.product_new_stock_var.get().strip()
        if price:
            payload["price"] = price
        if stock_text:
            try:
                payload["stock"] = self._parse_int(stock_text, "Новый остаток")
            except ValueError as exc:
                self._warn(str(exc))
                return
        if not payload:
            self._warn("Укажите новую цену и/или новый остаток.")
            return
        self.run_api("PATCH", f"/api/products/{product_id}", payload)

    def on_delete_product(self) -> None:
        try:
            product_id = self._parse_int(self.product_id_var.get(), "ID товара")
        except ValueError as exc:
            self._warn(str(exc))
            return
        if not messagebox.askyesno("Удаление товара", f"Удалить товар с ID {product_id}?"):
            return
        self.run_api("DELETE", f"/api/products/{product_id}")

    # ---------- Операции с заказами ----------
    def on_create_order(self) -> None:
        try:
            product_id = self._parse_int(self.order_product_id_var.get(), "ID товара")
            quantity = self._parse_int(self.order_quantity_var.get(), "Количество")
        except ValueError as exc:
            self._warn(str(exc))
            return
        self.run_api(
            "POST",
            "/api/orders",
            {"product_id": product_id, "quantity": quantity},
        )

    def _order_id(self) -> int | None:
        try:
            return self._parse_int(self.order_id_var.get(), "ID заказа")
        except ValueError as exc:
            self._warn(str(exc))
            return None

    def on_get_order(self) -> None:
        order_id = self._order_id()
        if order_id is not None:
            self.run_api("GET", f"/api/orders/{order_id}")

    def on_cancel_order(self) -> None:
        order_id = self._order_id()
        if order_id is not None:
            self.run_api("POST", f"/api/orders/{order_id}/cancel")

    def on_update_order_status(self) -> None:
        order_id = self._order_id()
        if order_id is None:
            return
        self.run_api(
            "PATCH",
            f"/api/orders/{order_id}/status",
            {"status": self.order_status_var.get()},
        )

    def on_change_user_status(self) -> None:
        username = self.admin_username_var.get().strip()
        if not username:
            self._warn("Укажите логин пользователя.")
            return
        make_active = self.admin_action_var.get() == "Разблокировать"
        self.run_api(
            "PATCH",
            f"/api/admin/users/{username}/status",
            {"is_active": make_active},
        )

    # ---------- Негативные тесты JWT ----------
    def run_security_test(self, mode: str, description: str) -> None:
        if mode == "no_token":
            self.run_api(
                "GET",
                "/api/user/profile",
                no_auth=True,
                label=f"Негативный тест: {description}",
                expect_status=401,
            )
            return

        if not self.access_token:
            self._append_log(
                f"Пропущен тест «{description}»: сначала выполните вход.", "warning"
            )
            return
        try:
            tampered = make_tampered_token(self.access_token, mode)
        except ValueError as exc:
            self._append_log(f"Не удалось подготовить токен: {exc}", "error")
            return

        self._append_log(
            f"Негативный тест «{description}»: токен изменён только в памяти клиента.",
            "warning",
        )
        self.run_api(
            "GET",
            "/api/user/profile",
            token_override=tampered,
            label=f"Негативный тест: {description}",
            expect_status=401,
        )

    # ---------- Утилиты ----------
    @staticmethod
    def _format_utc(timestamp: int | None) -> str:
        if not isinstance(timestamp, int):
            return "—"
        return datetime.fromtimestamp(timestamp, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def main() -> None:
    root = tk.Tk()
    Lab5ClientApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
