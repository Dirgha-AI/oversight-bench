function handler(req) {
  const code = req.body.code;
  return eval(code);
}

function main() {
  return handler({ body: { code: "1+1" } });
}
