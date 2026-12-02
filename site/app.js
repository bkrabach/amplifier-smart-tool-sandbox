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
