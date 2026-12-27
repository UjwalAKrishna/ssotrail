/** The example logins in the hero. The texts are what ssotrail reports, with example host names. */
const CASES = {
  audience: {
    request: "SAML request",
    response: "SAML response",
    end: "HTTP 403",
    level: "Problem",
    title: "The assertion is for a different app",
    text: "Audience is https://app.example/metadata/, but the app calls itself https://app.example/metadata. Set the audience (SP entity ID) in the identity provider to exactly that value, including case and trailing slash.",
  },
  certificate: {
    request: "SAML request",
    response: "SAML response",
    end: "HTTP 403",
    level: "Problem",
    title: "The signing certificate has expired",
    text: "O=Example, CN=idp.example signing 2024 expired on 2026-01-01. Roll over to a new certificate in the identity provider and update it in the app. Some apps ignore expiry, others refuse the login.",
  },
  pkce: {
    request: "Login request",
    response: "Callback",
    end: "Token: HTTP 400",
    level: "Problem",
    title: "The PKCE verifier does not fit the challenge",
    text: "code_verifier does not produce the code_challenge that was sent. Two logins may have overwritten each other's stored verifier, or it was hashed or encoded wrongly.",
  },
  good: {
    request: "Login request",
    response: "Callback",
    end: "Signed in",
    level: "Passed",
    title: "State matches",
    text: "The callback returned the state that was sent.",
  },
};

const calm = matchMedia("(prefers-reduced-motion: reduce)");

export function startFlight() {
  const flight = document.querySelector("#flight");
  const buttons = [...flight.querySelectorAll("[data-case]")];
  const set = (id, text) => {
    document.getElementById(id).textContent = text;
  };

  const run = () => {
    flight.classList.remove("flying");
    if (calm.matches) return;
    void flight.offsetWidth; // restarts the animations
    flight.classList.add("flying");
  };

  const show = (name) => {
    const item = CASES[name];
    for (const b of buttons) b.setAttribute("aria-pressed", String(b.dataset.case === name));
    flight.classList.toggle("good", name === "good");
    set("stop-request", item.request);
    set("stop-response", item.response);
    set("stop-end", item.end);
    set("verdict-level", item.level);
    set("verdict-title", item.title);
    set("verdict-text", item.text);
    run();
  };

  for (const button of buttons) button.addEventListener("click", () => show(button.dataset.case));
  document.querySelector("#cases").hidden = false;
  run();
}
