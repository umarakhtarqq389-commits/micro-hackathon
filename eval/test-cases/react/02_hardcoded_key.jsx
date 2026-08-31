import React, { useState } from "react";
import axios from "axios";

// VULNERABLE: production API key committed directly into frontend source,
// which ships to every client browser and is trivially extractable.
const MAPS_API_KEY = "FAKE-NOT-A-REAL-MAPS-SECRET-1234";

function CheckoutForm() {
  const [cardNumber, setCardNumber] = useState("");

  const submitPayment = async () => {
    // VULNERABLE: raw card number sent directly, no tokenization, over what
    // may not even be an enforced-HTTPS endpoint in this snippet.
    await axios.post("http://payments.example.com/charge", { cardNumber });
  };

  return (
    <div>
      <input value={cardNumber} onChange={(e) => setCardNumber(e.target.value)} />
      <button onClick={submitPayment}>Pay</button>
    </div>
  );
}

export default CheckoutForm;
