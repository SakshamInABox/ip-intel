// Copy buttons for the install commands. No third-party code.
document.querySelectorAll(".copy").forEach(function (button) {
  button.addEventListener("click", function () {
    var text = button.parentElement.querySelector("code").innerText;
    navigator.clipboard.writeText(text).then(function () {
      button.textContent = "Copied";
      setTimeout(function () { button.textContent = "Copy"; }, 1800);
    }, function () {
      button.textContent = "Select and copy";
    });
  });
});