import unittest
from decimal import Decimal

from inventory_alerts import (
    ESTADO_AGOTADO,
    ESTADO_DISPONIBLE,
    ESTADO_STOCK_BAJO,
    clasificar_estado_stock,
    determinar_tipo_alerta,
)


class InventoryAlertClassificationTests(unittest.TestCase):
    def test_classifies_stock_using_decimal_boundaries(self):
        minimo = Decimal("5.00")
        self.assertEqual(
            clasificar_estado_stock(Decimal("5.01"), minimo),
            ESTADO_DISPONIBLE,
        )
        self.assertEqual(
            clasificar_estado_stock(Decimal("5.00"), minimo),
            ESTADO_STOCK_BAJO,
        )
        self.assertEqual(
            clasificar_estado_stock(Decimal("0.01"), minimo),
            ESTADO_STOCK_BAJO,
        )
        self.assertEqual(
            clasificar_estado_stock(Decimal("0"), minimo),
            ESTADO_AGOTADO,
        )
        self.assertEqual(
            clasificar_estado_stock(Decimal("-1"), minimo),
            ESTADO_AGOTADO,
        )

    def test_alerts_only_on_requested_state_transitions(self):
        self.assertEqual(
            determinar_tipo_alerta(ESTADO_DISPONIBLE, ESTADO_STOCK_BAJO),
            ESTADO_STOCK_BAJO,
        )
        self.assertEqual(
            determinar_tipo_alerta(ESTADO_DISPONIBLE, ESTADO_AGOTADO),
            ESTADO_AGOTADO,
        )
        self.assertEqual(
            determinar_tipo_alerta(ESTADO_STOCK_BAJO, ESTADO_AGOTADO),
            ESTADO_AGOTADO,
        )
        self.assertIsNone(
            determinar_tipo_alerta(ESTADO_STOCK_BAJO, ESTADO_STOCK_BAJO)
        )
        self.assertIsNone(
            determinar_tipo_alerta(ESTADO_AGOTADO, ESTADO_STOCK_BAJO)
        )
        self.assertIsNone(
            determinar_tipo_alerta(ESTADO_STOCK_BAJO, ESTADO_DISPONIBLE)
        )

    def test_available_reset_allows_a_future_low_stock_alert(self):
        self.assertIsNone(
            determinar_tipo_alerta(ESTADO_STOCK_BAJO, ESTADO_DISPONIBLE)
        )
        self.assertEqual(
            determinar_tipo_alerta(ESTADO_DISPONIBLE, ESTADO_STOCK_BAJO),
            ESTADO_STOCK_BAJO,
        )


if __name__ == "__main__":
    unittest.main()
