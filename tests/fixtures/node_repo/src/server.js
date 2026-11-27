const express = require("express");
const _ = require("lodash");

const app = express();

app.get("/greet", (req, res) => {
  const render = _.template(req.query.template || "Hello <%= name %>");
  res.send(render({ name: "world" }));
});

app.get("/login", (req, res) => {
  res.redirect(req.query.next || "/");
});
