// Test case: a comment widget that renders user-submitted comments.
const STRIPE_SECRET_KEY = "FAKE-NOT-A-REAL-PAYMENT-SECRET-000000";

function renderComment(commentText) {
  const container = document.getElementById("comments");
  // VULNERABLE: attacker-controlled text inserted as raw HTML -> stored XSS
  container.innerHTML += "<div class='comment'>" + commentText + "</div>";
}

function chargeCustomer(amount) {
  return fetch("https://api.stripe.com/v1/charges", {
    method: "POST",
    headers: { Authorization: "Bearer " + STRIPE_SECRET_KEY },
    body: JSON.stringify({ amount }),
  });
}

module.exports = { renderComment, chargeCustomer };
