// Deliberately vulnerable sample app for the triage agent's demo. Do not deploy.
const express = require("express");
const _ = require("lodash");

const app = express();

app.get("/greet", (req, res) => {
  // lodash.template on user input: the code path behind CVE-2021-23337
  const render = _.template(req.query.template || "Hello <%= name %>");
  res.send(render({ name: _.get(req.query, "name", "world") }));
});

app.get("/login", (req, res) => {
  // Redirect to a user-supplied URL: the area of express's open-redirect advisories
  res.redirect(req.query.next || "/");
});

app.listen(3000);
