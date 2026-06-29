(() => {
  "use strict";

  const formatBytes = (bytes) => {
    if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
    const units = ["B", "KB", "MB", "GB"];
    const index = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
    const value = bytes / 1024 ** index;
    return `${value >= 10 || index === 0 ? value.toFixed(0) : value.toFixed(1)} ${units[index]}`;
  };

  const fileInput = document.querySelector("[data-file-input]");
  const fileSelection = document.querySelector("[data-file-selection]");

  if (fileInput && fileSelection) {
    fileInput.addEventListener("change", () => {
      const [file] = fileInput.files || [];
      fileSelection.textContent = file
        ? `${file.name} · ${formatBytes(file.size)}`
        : "Ningún archivo seleccionado";
    });
  }

  const resetForms = () => {
    document.querySelectorAll("[data-analysis-form]").forEach((form) => {
      form.removeAttribute("aria-busy");
      const button = form.querySelector("[data-submit-button]");
      const label = form.querySelector("[data-button-label]");
      const status = form.querySelector("[data-submit-status]");

      if (button) button.disabled = false;
      if (label?.dataset.originalLabel) label.textContent = label.dataset.originalLabel;
      if (status) status.textContent = "";
    });
  };

  document.querySelectorAll("[data-analysis-form]").forEach((form) => {
    const button = form.querySelector("[data-submit-button]");
    const label = form.querySelector("[data-button-label]");
    const status = form.querySelector("[data-submit-status]");

    if (label) label.dataset.originalLabel = label.textContent.trim();

    form.addEventListener("submit", () => {
      form.setAttribute("aria-busy", "true");
      if (button) button.disabled = true;

      const isSample = form.action.includes("analyze-sample");
      if (label) label.textContent = isSample ? "Analizando ejemplo…" : "Analizando archivo…";
      if (status) status.textContent = "El archivo se procesa localmente. Esta operación puede tardar unos segundos.";
    });
  });

  const writeClipboard = async (text) => {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return;
    }

    const temporary = document.createElement("textarea");
    temporary.value = text;
    temporary.setAttribute("readonly", "");
    temporary.style.position = "fixed";
    temporary.style.opacity = "0";
    document.body.appendChild(temporary);
    temporary.select();
    document.execCommand("copy");
    temporary.remove();
  };

  document.querySelectorAll("[data-copy-target]").forEach((button) => {
    button.addEventListener("click", async () => {
      const target = document.getElementById(button.dataset.copyTarget);
      const label = button.querySelector("[data-copy-label]");
      const status = document.querySelector("[data-copy-status]");
      const text = target?.textContent?.trim();

      if (!text) return;

      try {
        await writeClipboard(text);
        if (label) label.textContent = "Copiado";
        if (status) status.textContent = "Huella SHA-256 copiada al portapapeles.";
      } catch {
        if (label) label.textContent = "No copiado";
        if (status) status.textContent = "No fue posible copiar la huella. Selecciónala manualmente.";
      }

      window.setTimeout(() => {
        if (label) label.textContent = "Copiar";
      }, 1600);
    });
  });

  window.addEventListener("pageshow", resetForms);
})();
