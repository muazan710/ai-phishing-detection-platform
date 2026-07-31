// Popup script for Gmail extension

document.addEventListener('DOMContentLoaded', () => {
  const openOptionsBtn = document.getElementById('openOptions');
  
  openOptionsBtn.addEventListener('click', () => {
    if (chrome.runtime.openOptionsPage) {
      chrome.runtime.openOptionsPage();
    } else {
      window.open(chrome.runtime.getURL('options.html'));
    }
  });
});
