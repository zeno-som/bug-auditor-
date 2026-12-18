import fs from "node:fs";
import path from "node:path";

export interface SampleRepoSummary {
  id: string;
  label: string;
  ecosystem: "node" | "python";
  description: string;
  repo_source: string;
}

interface SampleRepoDefinition extends SampleRepoSummary {
  files: Record<string, string>;
}

const SAMPLE_REPOS: SampleRepoDefinition[] = [
  {
    id: "node-billing",
    label: "Node.js Billing Service",
    ecosystem: "node",
    description: "Order pricing & coupon engine with node --test baseline suite",
    repo_source: "sample://node-billing",
    files: {
      "package.json": JSON.stringify(
        {
          name: "sample-billing-service",
          version: "1.0.0",
          type: "module",
          scripts: {
            test: "node --test",
          },
        },
        null,
        2
      ),
      "README.md": `# Sample Billing Service

## Pricing Rules
- \`calculateOrderTotal(items, coupon)\` computes subtotal = sum(price * qty), applies percentage coupon discount up to \`maxDiscount\`, and never returns a negative total.
- \`splitInvoice(totalCents, participants)\` splits an invoice across \`participants >= 1\` people and throws a \`RangeError\` if \`participants <= 0\`.
`,
      "src/pricing.mjs": `/**
 * Calculate the final order total in cents after applying an optional percentage coupon.
 * Spec:
 * - Returns 0 for an empty item list.
 * - Percentage discount is capped by coupon.maxDiscount if provided.
 * - Final total must never be negative.
 * @param {Array<{ priceCents: number, qty: number }>} items
 * @param {{ percentOff?: number, maxDiscount?: number } | null} [coupon]
 * @returns {number}
 */
export function calculateOrderTotal(items, coupon = null) {
  if (!Array.isArray(items) || items.length === 0) {
    return 0;
  }

  let subtotal = 0;
  for (const item of items) {
    if (item.qty <= 0 || item.priceCents < 0) {
      throw new RangeError("Invalid line item");
    }
    subtotal += item.priceCents * item.qty;
  }

  let discount = 0;
  if (coupon && typeof coupon.percentOff === "number") {
    discount = Math.round((subtotal * coupon.percentOff) / 100);
    // BUG: applies Math.max instead of Math.min, inflating discount above the cap
    if (typeof coupon.maxDiscount === "number") {
      discount = Math.max(discount, coupon.maxDiscount);
    }
  }

  return subtotal - discount;
}

/**
 * Split an invoice total evenly across participants.
 * @param {number} totalCents
 * @param {number} participants
 * @returns {number[]}
 */
export function splitInvoice(totalCents, participants) {
  if (!Number.isInteger(participants) || participants <= 0) {
    throw new RangeError("participants must be a positive integer");
  }
  const base = Math.floor(totalCents / participants);
  const remainder = totalCents % participants;
  return Array.from({ length: participants }, (_, idx) => (idx < remainder ? base + 1 : base));
}
`,
      "test/pricing.test.mjs": `import test from "node:test";
import assert from "node:assert/strict";
import { calculateOrderTotal, splitInvoice } from "../src/pricing.mjs";

test("calculates basic subtotal without coupon", () => {
  assert.equal(calculateOrderTotal([{ priceCents: 1500, qty: 2 }]), 3000);
});

test("splits invoice remainder across first participants", () => {
  assert.deepEqual(splitInvoice(100, 3), [34, 33, 33]);
});
`,
    },
  },
  {
    id: "python-inventory",
    label: "Python Inventory Manager",
    ecosystem: "python",
    description: "Warehouse stock reservation & restock analytics with unittest suite",
    repo_source: "sample://python-inventory",
    files: {
      "README.md": `# Warehouse Inventory Manager

## Guarantees
- \`reserve_bundle(stock, order)\` is atomic: if any SKU lacks sufficient stock, no SKU balances are modified and \`ValueError\` is raised.
- \`average_daily_usage(sales_history)\` returns \`0.0\` when \`sales_history\` is empty.
`,
      "inventory.py": `def reserve_bundle(stock: dict[str, int], order: dict[str, int]) -> dict[str, int]:
    """Reserve all SKUs in an order atomically.

    Invariant: If any requested SKU is missing or insufficient, stock must remain unchanged
    and ValueError must be raised.
    """
    for sku, qty in order.items():
        if qty <= 0:
            raise ValueError(f"Quantity must be positive for {sku}")
        available = stock.get(sku, 0)
        if available < qty:
            raise ValueError(f"Insufficient stock for {sku}")
        # BUG: mutates caller's stock dict before validating remaining SKUs in order
        stock[sku] = available - qty
    return stock


def average_daily_usage(sales_history: list[int]) -> float:
    """Return average daily units sold, or 0.0 if sales_history is empty."""
    return sum(sales_history) / len(sales_history)
`,
      "tests/__init__.py": "",
      "tests/test_inventory.py": `import unittest
from inventory import average_daily_usage, reserve_bundle


class TestInventory(unittest.TestCase):
    def test_reserve_bundle_success(self):
        stock = {"sku-a": 10, "sku-b": 5}
        reserve_bundle(stock, {"sku-a": 3, "sku-b": 2})
        self.assertEqual(stock, {"sku-a": 7, "sku-b": 3})

    def test_average_daily_usage_non_empty(self):
        self.assertEqual(average_daily_usage([4, 6, 8]), 6.0)


if __name__ == "__main__":
    unittest.main()
`,
    },
  },
];

export function listSampleRepos(): SampleRepoSummary[] {
  return SAMPLE_REPOS.map(({ files: _files, ...summary }) => summary);
}

export function materializeSampleRepo(sampleId: string, destination: string): boolean {
  const sample = SAMPLE_REPOS.find((s) => s.id === sampleId);
  if (!sample) return false;

  fs.mkdirSync(destination, { recursive: true });
  for (const [relPath, content] of Object.entries(sample.files)) {
    const abs = path.join(destination, relPath);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, "utf-8");
  }
  return true;
}
