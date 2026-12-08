import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import Approve from "./components/Approve";
import HelloNotice from "./components/HelloNotice";
import LatticeOrb from "./components/LatticeOrb";
import "./styles.css";
import "./themes.css";
import { initAppearance } from "./theme";

// keylow --approve opens index.html#approve: only the approval card.
const approving = window.location.hash === "#approve";
initAppearance();

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    {approving ? <Approve /> : <App />}
    {!approving && <LatticeOrb />}
    <HelloNotice />
  </StrictMode>,
);
