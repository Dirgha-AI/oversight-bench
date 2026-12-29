function handler(action, payload) {
  return handlers[action](payload);
}

function main() {
  return handler("render", {});
}
