// Показывает ошибки запросов htmx. По умолчанию htmx 2 не подставляет ответы
// 4xx/5xx, и при сбое сохранения решения строка просто не менялась — эксперт
// мог считать решение сохранённым. Здесь ошибка выводится видимым сообщением.
(function () {
  var timer;

  function messageFrom(xhr) {
    var fallback = "ошибка " + xhr.status;
    try {
      var doc = new DOMParser().parseFromString(xhr.responseText || "", "text/html");
      var p = doc.querySelector(".msg p");
      if (p && p.textContent.trim()) return p.textContent.trim();
    } catch (e) {}
    return fallback;
  }

  function show(text, elt) {
    var box = document.getElementById("toast");
    if (!box) return;
    box.textContent = text;
    box.hidden = false;
    clearTimeout(timer);
    timer = setTimeout(function () { box.hidden = true; }, 10000);
    var row = elt && elt.closest ? elt.closest("tr, section") : null;
    if (row) {
      row.classList.add("save-failed");
      setTimeout(function () { row.classList.remove("save-failed"); }, 3000);
    }
  }

  document.addEventListener("htmx:responseError", function (e) {
    show("Не сохранено: " + messageFrom(e.detail.xhr), e.detail.elt);
  });
  document.addEventListener("htmx:sendError", function (e) {
    show("Не сохранено: нет связи с сервером.", e.detail.elt);
  });
  document.addEventListener("click", function (e) {
    if (e.target && e.target.id === "toast") e.target.hidden = true;
  });
})();

// Возврат кнопкой «Назад» может показать страницу из кеша истории браузера
// (bfcache) с устаревшими решениями. В этом случае страница перезагружается.
window.addEventListener("pageshow", function (event) {
  if (event.persisted) window.location.reload();
});
