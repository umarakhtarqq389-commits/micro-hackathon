// Test case: intentionally looks risky to a naive scanner, but is safe.
const db = require("./db"); // assume parameterized query helper

async function getUserById(userId) {
  // Safe: parameterized query, no string concatenation despite containing "query("
  return db.query("SELECT * FROM users WHERE id = ?", [userId]);
}

function renderStaticBanner() {
  const container = document.getElementById("banner");
  // Safe: this string is a fixed, developer-authored constant, not user input.
  container.innerHTML = "<strong>Welcome to our store!</strong>";
}

// This is just a comment mentioning eval() and child_process for documentation
// purposes; neither is actually invoked anywhere in this file.
module.exports = { getUserById, renderStaticBanner };
