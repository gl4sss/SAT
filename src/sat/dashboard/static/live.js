// SAT 대시보드의 실시간 갱신.
// 정해진 간격으로 지금 보는 화면을 다시 받아, 바뀐 구역만 바꿔 끼운다. 화면 전체를 다시
// 그리지 않으므로 스크롤 위치가 그대로이고, 사용자가 무언가 적고 있는 구역은 건드리지 않는다.
// 요청은 이 대시보드의 주소로만 보낸다.
(function () {
  "use strict";

  var body = document.body;
  var interval = parseInt(body.getAttribute("data-refresh-ms"), 10) || 1000;
  var badge = document.getElementById("live");
  var busy = false;

  // 사용자가 고쳐 놓은 입력이 있는지. 처음 값과 달라진 것만 본다.
  function edited(region) {
    var fields = region.querySelectorAll("input, textarea, select");
    for (var i = 0; i < fields.length; i++) {
      var field = fields[i];
      if (field.type === "hidden" || field.type === "submit") continue;
      if (field.type === "radio" || field.type === "checkbox") {
        if (field.checked !== field.defaultChecked) return true;
      } else if (field.tagName === "SELECT") {
        for (var j = 0; j < field.options.length; j++) {
          if (field.options[j].selected !== field.options[j].defaultSelected) return true;
        }
      } else if (field.value !== field.defaultValue) {
        return true;
      }
    }
    return false;
  }

  // 사용자가 쓰고 있는 구역인지. 입력 중이거나, 글을 긁어 놓았거나, 고쳐 놓은 입력이 있으면 그렇다.
  function inUse(region) {
    var active = document.activeElement;
    if (active && active !== body && region.contains(active) &&
        /^(INPUT|TEXTAREA|SELECT)$/.test(active.tagName)) {
      return true;
    }
    var selection = window.getSelection ? window.getSelection() : null;
    if (selection && !selection.isCollapsed && selection.anchorNode &&
        region.contains(selection.anchorNode)) {
      return true;
    }
    return edited(region);
  }

  function show(state, text) {
    if (!badge) return;
    badge.className = "live live-" + state;
    badge.textContent = text;
  }

  function clock() {
    var now = new Date();
    function two(n) { return (n < 10 ? "0" : "") + n; }
    return two(now.getHours()) + ":" + two(now.getMinutes()) + ":" + two(now.getSeconds());
  }

  // 응답이 없으면 기본값으로 닫히는 요청의 남은 시간을 센다. 닫히는 시각은 서버가 정해 준다.
  function countdowns() {
    var marks = document.querySelectorAll("[data-deadline]");
    var now = Date.now() / 1000;
    for (var i = 0; i < marks.length; i++) {
      var mark = marks[i];
      var left = Math.ceil(parseInt(mark.getAttribute("data-deadline"), 10) - now);
      var choice = mark.getAttribute("data-choice") || "";
      var text = left > 0
        ? left + "초 뒤 `" + choice + "`으로 자동 응답"
        : "응답 시간이 지났다. 검토가 돌고 있으면 다음 워커 호출이 끝날 때 `" + choice + "`으로 닫힌다";
      if (mark.textContent !== text) mark.textContent = text;
      mark.className = "tag countdown " + (left > 10 ? "tag-warn" : "tag-off");
    }
  }

  // 남은 시간처럼 화면에서만 바뀌는 글은 빼고 견준다. 그것 때문에 구역을 매번 다시 그리지 않는다.
  function plain(node) {
    var copy = node.cloneNode(true);
    var marks = copy.querySelectorAll("[data-deadline]");
    for (var i = 0; i < marks.length; i++) {
      marks[i].textContent = "";
      marks[i].removeAttribute("class");
    }
    // 펼쳐 둔 접힘 상자도 화면에서만 바뀐 것이다. 이것 때문에 다시 그리면 읽는 중에 도로 접힌다.
    var folds = copy.querySelectorAll("details[open]");
    for (var j = 0; j < folds.length; j++) folds[j].removeAttribute("open");
    return copy.innerHTML;
  }

  function refresh() {
    if (busy || document.hidden) return;
    busy = true;
    fetch(window.location.href, { cache: "no-store", credentials: "same-origin" })
      .then(function (response) {
        if (!response.ok) throw new Error(String(response.status));
        return response.text();
      })
      .then(function (html) {
        var fresh = new DOMParser().parseFromString(html, "text/html");
        var held = false;
        var regions = document.querySelectorAll("[data-live]");
        for (var i = 0; i < regions.length; i++) {
          var region = regions[i];
          var name = region.getAttribute("data-live");
          var update = fresh.querySelector('[data-live="' + name + '"]');
          if (!update || plain(update) === plain(region)) continue;
          if (inUse(region)) { held = true; continue; }
          region.innerHTML = update.innerHTML;
        }
        // 서버가 다시 뜨면 양식의 토큰이 바뀐다. 갱신을 멈춘 구역의 양식도 토큰은 맞춰 둔다.
        var token = fresh.querySelector('input[name="token"]');
        if (token) {
          var stale = document.querySelectorAll('input[name="token"]');
          for (var k = 0; k < stale.length; k++) stale[k].value = token.value;
        }
        if (fresh.title) document.title = fresh.title;
        countdowns();
        show(held ? "held" : "ok", held ? "입력 중인 구역은 멈춤 · " + clock() : "실시간 · " + clock());
      })
      .catch(function () {
        show("lost", "연결이 끊김");
      })
      .then(function () {
        busy = false;
      });
  }

  setInterval(refresh, interval);
  setInterval(countdowns, 1000);
  countdowns();
  document.addEventListener("visibilitychange", function () {
    if (!document.hidden) refresh();
  });
})();
