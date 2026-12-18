const test = require("node:test");
const assert = require("node:assert/strict");
const { createStore } = require("../../static/js/manage-page-interaction.js");

test("inventory filtering and active count ignore surrounding whitespace", () => {
    const store = createStore();
    store.dispatch({ type: "inventorySnapshotReceived", items: [
        { name: "alpha", tags: ["prod"] },
        { name: "beta", tags: ["dev"] }
    ] });
    store.dispatch({ type: "filtersChanged", patch: { tag: " ", search: "  " } });
    const inventory = store.getView().inventory;
    assert.equal(inventory.activeFilterCount, 0);
    assert.deepEqual(inventory.filteredNames, ["alpha", "beta"]);
    store.dispatch({ type: "filtersChanged", patch: { tag: " prod ", search: " alpha " } });
    assert.deepEqual(store.getView().inventory.filteredNames, ["alpha"]);
});
