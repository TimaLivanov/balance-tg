// Проверка разбора ответа Interactions API без запуска Worker.
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');

let src = fs.readFileSync('src/worker.js', 'utf8');
src = src.slice(0, src.indexOf('export default {'));
src += '\nmodule.exports={interactionAnswer};';
const sandbox = {
  console,
  module: { exports: {} },
  Date,
  Math,
  Number,
  String,
  Object,
  Array,
  Set,
  Map,
  RegExp,
  JSON,
  parseInt,
  parseFloat,
  isNaN,
};
sandbox.globalThis = sandbox;
vm.createContext(sandbox);
vm.runInContext(src, sandbox);
const { interactionAnswer } = sandbox.module.exports;

assert.strictEqual(
  interactionAnswer({
    steps: [
      { type: 'model_output', content: [{ type: 'text', text: 'Ответ' }] },
    ],
  }),
  'Ответ',
);

assert.strictEqual(interactionAnswer({ output_text: 'Короткий ответ' }), 'Короткий ответ');
assert.strictEqual(interactionAnswer({ output: 'Строковый ответ' }), 'Строковый ответ');
assert.strictEqual(
  interactionAnswer({ output: [{ type: 'text', text: 'Из output' }] }),
  'Из output',
);
assert.strictEqual(interactionAnswer({ steps: [] }), '');

console.log('ai_answer: 5 тестов пройдено');
