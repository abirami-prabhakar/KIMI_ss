const lodash = require("lodash");
const { exec } = require("child_process");

export function unsafeLookup(userInput) {
  return lodash.get({ profile: { name: "demo" } }, userInput);
}

export function unsafeCommand(userInput) {
  return exec("printf " + userInput);
}
