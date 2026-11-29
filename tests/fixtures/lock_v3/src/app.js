const express = require("express");
const _ = require("lodash");
const app = express();
app.get("/", (req, res) => res.send(_.escape(req.query.q)));
