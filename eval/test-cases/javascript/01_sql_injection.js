// Test case: Express route that searches products by name.
const express = require("express");
const mysql = require("mysql");
const app = express();

const db = mysql.createConnection({ host: "localhost", user: "root", database: "shop" });

app.get("/search", (req, res) => {
  const term = req.query.q;

  // VULNERABLE: user input concatenated directly into the SQL string
  const sql = "SELECT * FROM products WHERE name LIKE '%" + term + "%'";

  db.query(sql, (err, results) => {
    if (err) return res.status(500).send("error");
    res.json(results);
  });
});

module.exports = app;
