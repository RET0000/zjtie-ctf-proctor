// Map the same public URLs as the embedded Rust dashboard.
const path = require("node:path");

module.exports = function adminAsset(name) {
  return name === "logo.png"
    ? path.join(__dirname, "../../assets/logo.png")
    : path.join(__dirname, "../public/admin", name || "index.html");
};
