
function shellTop() {
  try {
    return top.document.body?.dataset.shell === "true" ? top : null;
  } catch {
    return null;
  }
}
const cloakHost = shellTop() ?? window;

let inFrame;

try {
  inFrame = window !== top && !shellTop();
} catch (e) {
  inFrame = true;
}
if (store.get("ab") == null) store.set("ab", "true");
if (!inFrame && !navigator.userAgent.includes("Firefox") && store.get("ab") === "true") {
  const popup = open("about:blank", "_blank");
  if (popup && !popup.closed) {
    const doc = popup.document;
    const iframe = doc.createElement("iframe");
    const style = iframe.style;
    const link = doc.createElement("link");
    const script = doc.createElement("script");

    const name = store.get("name") || "My Drive - Google Drive";
    const icon = store.get("icon") || "https://ssl.gstatic.com/docs/doclist/images/drive_2022q3_32dp.png";

    doc.title = (window.laceTitle || (s => s))(name);
    link.rel = "icon";
    link.href = absoluteUrl(icon);

    iframe.src = cloakHost.location.href;
    style.position = "fixed";
    style.top = style.bottom = style.left = style.right = 0;
    style.border = style.outline = "none";
    style.width = style.height = "100%";

    script.textContent = `
      window.onbeforeunload = function (event) {
        const confirmationMessage = 'Leave Site?';
        (event || window.event).returnValue = confirmationMessage;
        return confirmationMessage;
      };
    `;

    doc.head.appendChild(link);
    doc.head.appendChild(script);
    doc.body.appendChild(iframe);

    const pLink = reconstructNavigationUrl(store.get("pLink")) ?? getRandomUrl();
    cloakHost.location.replace(pLink);
  }
}

const SplashT = [
  "Over 8 Million Users since 2023",
  "Fastest growing proxy server",
  "Made by xBubbo",
  "Check out discord.gg/interstellar :)",
  "Thanks for using the site",
  "Follow us on Tiktok (@useinterstellar)",
  "Subscribe to us on YouTube (@unblocking)",
  "Subscribe to my Youtube (@xbubbo)",
  "Check out the settings page",
  "Check out our Patreon (https://www.patreon.com/gointerstellar)",
];

let SplashI = Math.floor(Math.random() * SplashT.length);
const SplashE = document.getElementById("splash");

const laceSplash = window.laceTitle ? s => window.laceTitle(s, false) : s => s;
function paintSplash() {
  if (!SplashE) return;
  SplashE.innerText = laceSplash(SplashT[SplashI]);
}

function cycleSplash() {
  if (!SplashE) return;
  SplashI = (SplashI + 1) % SplashT.length;
  paintSplash();
  SplashE.style.animation = "none";
  void SplashE.offsetWidth;
  SplashE.style.animation = "";
}

paintSplash();
SplashE?.addEventListener("click", cycleSplash);

function getRandomUrl() {
  const randomUrls = [
    "https://kahoot.it",
    "https://classroom.google.com",
    "https://drive.google.com",
    "https://google.com",
    "https://docs.google.com",
    "https://slides.google.com",
    "https://www.nasa.gov",
    "https://blooket.com",
    "https://clever.com",
    "https://edpuzzle.com",
    "https://khanacademy.org",
    "https://wikipedia.org",
    "https://dictionary.com",
  ];
  return randomUrls[randRange(0, randomUrls.length)];
}

function randRange(min, max) {
  return Math.floor(Math.random() * (max - min) + min);
}

function openHomeAboutBlank() {
  if (navigator.userAgent.includes("Firefox")) {
    return;
  }

  const popup = open("about:blank", "_blank");
  if (!popup || popup.closed) {
    alert("Window blocked. Please allow popups for this site.");
    return;
  }

  const doc = popup.document;
  const iframe = doc.createElement("iframe");
  const link = doc.createElement("link");
  const script = doc.createElement("script");
  doc.title = (window.laceTitle || (s => s))(store.get("name") || "My Drive - Google Drive");
  link.rel = "icon";
  link.href = absoluteUrl(store.get("icon") || "https://ssl.gstatic.com/docs/doclist/images/drive_2022q3_32dp.png");
  iframe.src = cloakHost.location.href;
  Object.assign(iframe.style, { position: "fixed", inset: "0", border: "none", outline: "none", width: "100%", height: "100%" });
  script.textContent = "window.onbeforeunload = event => { const message = 'Leave Site?'; (event || window.event).returnValue = message; return message; };";
  doc.head.append(link, script);
  doc.body.appendChild(iframe);

  const panicLink = reconstructNavigationUrl(store.get("pLink")) ?? getRandomUrl();
  cloakHost.location.replace(panicLink);
}


window.initInterstellarAuth = async nav => {
  const container = nav.querySelector(".nav-bar-right");
  if (!container || container.querySelector("#account-control")) return;

  const control = document.createElement("div");
  control.id = "account-control";
  control.className = "account-control";
  control.textContent = "Checking account…";
  container.appendChild(control);

  const showSignIn = () => {
    control.replaceChildren();
    const signIn = document.createElement("a");
    signIn.id = "google-sign-in";
    signIn.className = "google-sign-in";
    signIn.href = "/auth/google";
    // Google blocks OAuth pages inside iframes; start the flow in the top-level page.
    signIn.target = "_top";
    signIn.textContent = "Sign in with Google";
    control.appendChild(signIn);
  };

  try {
    const response = await fetch("/auth/me", { credentials: "same-origin", cache: "no-store" });
    if (!response.ok) {
      showSignIn();
      return;
    }
    const result = await response.json();
    if (!result.authenticated || !result.user) {
      showSignIn();
      return;
    }

    control.replaceChildren();
    const label = document.createElement("span");
    label.className = "account-label";
    label.textContent = result.user.name || result.user.email;
    label.title = result.user.email;
    const signOut = document.createElement("button");
    signOut.className = "google-sign-out";
    signOut.type = "button";
    signOut.textContent = "Sign out";
    signOut.addEventListener("click", async () => {
      signOut.disabled = true;
      try {
        const logout = await fetch("/auth/logout", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: "{}",
        });
        if (!logout.ok) throw new Error("Sign-out failed");
        showSignIn();
      } catch {
        signOut.disabled = false;
        signOut.textContent = "Try again";
      }
    });
    control.append(label, signOut);
  } catch {
    control.textContent = "Account unavailable";
  }
};

document.getElementById("about-blank-button")?.addEventListener("click", openHomeAboutBlank);

(function buildHeading() {
  const heading = document.querySelector("h1.title");
  if (!heading) return;
  const codes = [73, 110, 116, 101, 114, 115, 116, 101, 108, 108, 97, 114];
  const twins = { 116: "т", 101: "е", 115: "ѕ", 97: "а", 73: "І" };
  const invisible = ["​", "‌", "‍", "⁠"];
  const wrappers = ["span", "x-a", "x-b", "ab-x", "s-p", "n-a"];
  const rand = n => Math.floor(Math.random() * n);
  const frag = document.createDocumentFragment();
  for (let i = 0; i < codes.length; ) {
    const size = 1 + rand(3);
    let piece = "";
    for (const code of codes.slice(i, i + size)) piece += twins[code] && Math.random() < 0.4 ? twins[code] : String.fromCharCode(code);
    i += size;
    const node = document.createElement(wrappers[rand(wrappers.length)]);
    node.textContent = piece;
    frag.appendChild(node);
    if (i < codes.length) frag.appendChild(document.createTextNode(invisible[rand(invisible.length)]));
  }
  heading.replaceChildren(frag);
})();
