(function () {
  function backToLogin() {
    location.replace('/docs/');
  }

  function post(path) {
    return fetch(path, { method: 'POST', credentials: 'same-origin' });
  }

  function logout() {
    return post('/auth/logout')
      .then(function (res) {
        if (res.status !== 401) {
          return res;
        }
        return post('/auth/refresh').then(function () {
          return post('/auth/logout');
        });
      })
      .catch(function () {});
  }

  document.getElementById('logout').addEventListener('click', function () {
    logout().then(backToLogin);
  });

  Scalar.createApiReference('#app', {
    url: 'openapi.json',
    telemetry: false,
    showDeveloperTools: 'never',
    agent: { disabled: true },
    mcp: { disabled: true },
    hideOpenInAiLinks: true,
    hideClientButton: true,
    proxyUrl: '',
    customFetch: async function (input, init) {
      const response = await fetch(input, init);
      if (response.ok && new URL(response.url).pathname.endsWith('/auth/logout')) {
        backToLogin();
      }
      return response;
    },
  });
})();
