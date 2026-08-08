const lodash = require("lodash");

if (lodash.VERSION !== "4.17.21") {
  throw new Error(`Expected remediated lodash 4.17.21, received ${lodash.VERSION}`);
}

console.log("acceptance build passed");
