import React from "react";
import { createRoot } from "react-dom/client";
import "./site.css";
import SiteApp from "./SiteApp.jsx";

createRoot(document.getElementById("root")).render(
  <React.StrictMode>
    <SiteApp />
  </React.StrictMode>
);
