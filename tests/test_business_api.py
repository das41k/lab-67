import uuid
from decimal import Decimal

import httpx

from tests.helpers import auth_headers


def _create_product(base: str, headers: dict, *, price: str = "100.00", stock: int = 10) -> dict:
    response = httpx.post(
        f"{base}/api/products",
        headers=headers,
        json={
            "name": f"Test product {uuid.uuid4()}",
            "description": "Товар для интеграционного теста",
            "price": price,
            "stock": stock,
        },
        timeout=10,
    )
    assert response.status_code == 201, response.text
    return response.json()


def _product_stock(base: str, headers: dict, product_id: int) -> int:
    response = httpx.get(f"{base}/api/products", headers=headers, timeout=10)
    assert response.status_code == 200
    for product in response.json():
        if product["id"] == product_id:
            return product["stock"]
    raise AssertionError(f"Товар {product_id} не найден")


def test_product_crud_and_validation(servers, token_factory):
    base = servers.resource_url
    admin = auth_headers(token_factory("admin")["access_token"])
    manager = auth_headers(token_factory("manager")["access_token"])
    user = auth_headers(token_factory("user")["access_token"])

    name = f"Ноутбук для теста {uuid.uuid4()}"
    created = httpx.post(
        f"{base}/api/products",
        headers=admin,
        json={"name": name, "description": "Описание", "price": "1500.50", "stock": 5},
        timeout=10,
    )
    assert created.status_code == 201
    product = created.json()
    product_id = product["id"]
    assert product["name"] == name
    assert Decimal(str(product["price"])) == Decimal("1500.50")
    assert product["stock"] == 5
    assert product["is_active"] is True

    # Дубликат названия и некорректные данные отклоняются
    duplicate = httpx.post(
        f"{base}/api/products",
        headers=admin,
        json={"name": name, "price": "10.00", "stock": 1},
        timeout=10,
    )
    assert duplicate.status_code == 409

    for bad_payload in (
        {"name": f"Bad price {uuid.uuid4()}", "price": "-1.00", "stock": 1},
        {"name": f"Bad stock {uuid.uuid4()}", "price": "10.00", "stock": -5},
        {"name": "", "price": "10.00", "stock": 1},
    ):
        invalid = httpx.post(f"{base}/api/products", headers=admin, json=bad_payload, timeout=10)
        assert invalid.status_code == 422, bad_payload

    # Каталог: защищённый и публичный
    listing = httpx.get(f"{base}/api/products", headers=user, timeout=10)
    assert listing.status_code == 200
    assert any(item["id"] == product_id for item in listing.json())
    public_catalog = httpx.get(f"{base}/api/public/catalog", timeout=10)
    assert any(item["id"] == product_id for item in public_catalog.json())

    # Изменение цены и остатка менеджером
    updated = httpx.patch(
        f"{base}/api/products/{product_id}",
        headers=manager,
        json={"price": "1999.99", "stock": 12},
        timeout=10,
    )
    assert updated.status_code == 200
    assert Decimal(str(updated.json()["price"])) == Decimal("1999.99")
    assert updated.json()["stock"] == 12

    missing = httpx.patch(
        f"{base}/api/products/999999",
        headers=manager,
        json={"stock": 1},
        timeout=10,
    )
    assert missing.status_code == 404

    # Удаление: пользователь не может, менеджер может
    assert httpx.delete(f"{base}/api/products/{product_id}", headers=user, timeout=10).status_code == 403
    deleted = httpx.delete(f"{base}/api/products/{product_id}", headers=manager, timeout=10)
    assert deleted.status_code == 204
    assert httpx.delete(f"{base}/api/products/{product_id}", headers=manager, timeout=10).status_code == 404

    listing_after = httpx.get(f"{base}/api/products", headers=user, timeout=10).json()
    assert all(item["id"] != product_id for item in listing_after)


def test_order_creation_stock_and_ownership(servers, token_factory):
    base = servers.resource_url
    admin = auth_headers(token_factory("admin")["access_token"])
    manager = auth_headers(token_factory("manager")["access_token"])
    user = auth_headers(token_factory("user")["access_token"])

    product = _create_product(base, admin, price="100.00", stock=10)
    product_id = product["id"]

    # USER создаёт заказ: цена и сумма считаются на сервере
    created = httpx.post(
        f"{base}/api/orders",
        headers=user,
        json={"product_id": product_id, "quantity": 3},
        timeout=10,
    )
    assert created.status_code == 201, created.text
    order = created.json()
    order_id = order["id"]
    assert order["owner_username"] == "user"
    assert order["status"] == "NEW"
    assert Decimal(str(order["unit_price"])) == Decimal("100.00")
    assert Decimal(str(order["total"])) == Decimal("300.00")
    assert _product_stock(base, admin, product_id) == 7

    # Недостаточно товара на складе
    too_many = httpx.post(
        f"{base}/api/orders",
        headers=user,
        json={"product_id": product_id, "quantity": 8},
        timeout=10,
    )
    assert too_many.status_code == 409
    assert _product_stock(base, admin, product_id) == 7

    # ADMIN тоже может быть покупателем; его заказ USER видеть не должен
    admin_order_response = httpx.post(
        f"{base}/api/orders",
        headers=admin,
        json={"product_id": product_id, "quantity": 2},
        timeout=10,
    )
    assert admin_order_response.status_code == 201
    admin_order_id = admin_order_response.json()["id"]
    assert _product_stock(base, admin, product_id) == 5

    user_orders = httpx.get(f"{base}/api/orders", headers=user, timeout=10)
    assert user_orders.status_code == 200
    user_order_ids = {item["id"] for item in user_orders.json()}
    assert order_id in user_order_ids
    assert admin_order_id not in user_order_ids
    assert all(item["owner_username"] == "user" for item in user_orders.json())

    for headers in (manager, admin):
        all_orders = httpx.get(f"{base}/api/orders", headers=headers, timeout=10)
        assert all_orders.status_code == 200
        ids = {item["id"] for item in all_orders.json()}
        assert {order_id, admin_order_id}.issubset(ids)

    # USER не может читать, отменять или менять статус чужого заказа
    assert httpx.get(f"{base}/api/orders/{admin_order_id}", headers=user, timeout=10).status_code == 403
    assert httpx.post(f"{base}/api/orders/{admin_order_id}/cancel", headers=user, timeout=10).status_code == 403
    assert httpx.patch(
        f"{base}/api/orders/{order_id}/status",
        headers=user,
        json={"status": "PROCESSING"},
        timeout=10,
    ).status_code == 403
    assert httpx.get(f"{base}/api/orders/{admin_order_id}", headers=manager, timeout=10).status_code == 200

    # Владелец отменяет свой заказ — остаток возвращается на склад
    cancelled = httpx.post(f"{base}/api/orders/{order_id}/cancel", headers=user, timeout=10)
    assert cancelled.status_code == 200
    assert cancelled.json()["status"] == "CANCELLED"
    assert _product_stock(base, admin, product_id) == 8  # 5 + 3

    repeat_cancel = httpx.post(f"{base}/api/orders/{order_id}/cancel", headers=user, timeout=10)
    assert repeat_cancel.status_code == 409

    assert httpx.get(f"{base}/api/orders/999999", headers=user, timeout=10).status_code == 404
    # Чужой заказ не изменился
    admin_order = httpx.get(f"{base}/api/orders/{admin_order_id}", headers=admin, timeout=10)
    assert admin_order.status_code == 200
    assert admin_order.json()["status"] == "NEW"


def test_order_status_transitions_and_manager_report(servers, token_factory):
    base = servers.resource_url
    admin = auth_headers(token_factory("admin")["access_token"])
    manager = auth_headers(token_factory("manager")["access_token"])
    user = auth_headers(token_factory("user")["access_token"])

    product = _create_product(base, manager, price="250.00", stock=6)
    product_id = product["id"]

    def create_user_order(quantity: int) -> int:
        response = httpx.post(
            f"{base}/api/orders",
            headers=user,
            json={"product_id": product_id, "quantity": quantity},
            timeout=10,
        )
        assert response.status_code == 201, response.text
        return response.json()["id"]

    report_before = httpx.get(f"{base}/api/manager/reports", headers=manager, timeout=10)
    assert report_before.status_code == 200
    before = report_before.json()
    assert set(before["by_status"]) == {"NEW", "PROCESSING", "SHIPPED", "COMPLETED", "CANCELLED"}
    revenue_before = Decimal(str(before["revenue"]))

    order_id = create_user_order(2)

    # Допустимая цепочка NEW -> PROCESSING -> SHIPPED -> COMPLETED
    for target in ("PROCESSING", "SHIPPED", "COMPLETED"):
        response = httpx.patch(
            f"{base}/api/orders/{order_id}/status",
            headers=manager,
            json={"status": target},
            timeout=10,
        )
        assert response.status_code == 200, response.text
        assert response.json()["status"] == target

    # Недопустимые переходы и повтор статуса
    assert httpx.patch(
        f"{base}/api/orders/{order_id}/status",
        headers=manager,
        json={"status": "CANCELLED"},
        timeout=10,
    ).status_code == 409
    assert httpx.patch(
        f"{base}/api/orders/{order_id}/status",
        headers=manager,
        json={"status": "COMPLETED"},
        timeout=10,
    ).status_code == 409
    assert httpx.patch(
        f"{base}/api/orders/999999/status",
        headers=manager,
        json={"status": "PROCESSING"},
        timeout=10,
    ).status_code == 404

    report_after = httpx.get(f"{base}/api/manager/reports", headers=manager, timeout=10).json()
    after = report_after
    assert after["orders_total"] == before["orders_total"] + 1
    assert Decimal(str(after["revenue"])) - revenue_before == Decimal("500.00")
    assert after["by_status"]["COMPLETED"] == before["by_status"]["COMPLETED"] + 1
    assert after["users_total"] == before["users_total"] == 3

    # Нельзя перескочить NEW -> SHIPPED; ADMIN может отменить заказ и вернуть остаток
    second_order_id = create_user_order(1)
    stock_after_orders = _product_stock(base, admin, product_id)
    assert stock_after_orders == 3  # 6 - 2 - 1
    invalid_jump = httpx.patch(
        f"{base}/api/orders/{second_order_id}/status",
        headers=manager,
        json={"status": "SHIPPED"},
        timeout=10,
    )
    assert invalid_jump.status_code == 409

    cancelled_by_admin = httpx.patch(
        f"{base}/api/orders/{second_order_id}/status",
        headers=admin,
        json={"status": "CANCELLED"},
        timeout=10,
    )
    assert cancelled_by_admin.status_code == 200
    assert cancelled_by_admin.json()["status"] == "CANCELLED"
    assert _product_stock(base, admin, product_id) == 4  # возвращена 1 единица

    # Пользователь не получает отчёт менеджера
    assert httpx.get(f"{base}/api/manager/reports", headers=user, timeout=10).status_code == 403


def test_admin_users_endpoint_does_not_expose_secrets(servers, token_factory):
    admin = auth_headers(token_factory("admin")["access_token"])
    response = httpx.get(f"{servers.resource_url}/api/admin/users", headers=admin, timeout=10)
    assert response.status_code == 200
    users = response.json()
    assert {user["username"] for user in users} == {"admin", "manager", "user"}
    for user in users:
        assert "password" not in " ".join(user.keys()).lower()
        assert set(user.keys()) == {"username", "full_name", "email", "role", "is_active"}
