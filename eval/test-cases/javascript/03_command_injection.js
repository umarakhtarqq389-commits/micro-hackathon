// Test case: an image-conversion microservice endpoint.
const { exec } = require("child_process");
const express = require("express");
const app = express();

app.get("/convert", (req, res) => {
  const filename = req.query.file;

  // VULNERABLE: filename from the query string is interpolated into a shell command
  exec(`convert ${filename} output.png`, (err, stdout) => {
    if (err) return res.status(500).send("conversion failed");
    res.send("done");
  });
});

module.exports = app;
