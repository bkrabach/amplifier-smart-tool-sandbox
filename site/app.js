const button = document.getElementById("copy");
const command = document.getElementById("install-command");
const status = document.getElementById("copy-status");
if (button && command && status) {
  button.hidden = false;
  button.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(command.textContent.trim());
      status.textContent = "Installation command copied.";
      button.textContent = "Copied";
    } catch {
      const selection = window.getSelection();
      const range = document.createRange();
      range.selectNodeContents(command);
      selection.removeAllRanges();
      selection.addRange(range);
      status.textContent =
        "Copy is unavailable. The command is selected; copy it with your keyboard.";
      button.textContent = "Select command";
    }
  });
}

const video = document.getElementById("intro-video");
const captionButton = document.getElementById("video-captions");
if (video && captionButton && video.textTracks.length) {
  const captions = video.textTracks[0];
  captions.mode = "disabled";
  captionButton.hidden = false;
  const syncCaptions = () => {
    const enabled = captions.mode === "showing";
    captionButton.setAttribute("aria-pressed", String(enabled));
    captionButton.textContent = enabled ? "Captions: on" : "Captions: off";
  };
  captionButton.addEventListener("click", () => {
    captions.mode = captions.mode === "showing" ? "disabled" : "showing";
    syncCaptions();
  });
  video.textTracks.addEventListener("change", syncCaptions);
}
