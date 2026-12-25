const fs = require('fs');
const path = require('path');
const YAML = require('yaml');

// Test registration is synchronous, so read the local contract once at import.
const document = YAML.parse(fs.readFileSync(path.join(__dirname, '../../openapi.yaml'), 'utf8'));
const resolve = schema => schema.$ref
  ? resolve(schema.$ref.slice(2).split('/').reduce((node, key) => node[key], document))
  : schema;

const queryParameter = (endpoint, name) => document.paths[`/api/v1${endpoint}`].get.parameters
  .map(resolve)
  .find(parameter => parameter.in === 'query' && parameter.name === name);

const declaresQueryParameter = (endpoint, name) => queryParameter(endpoint, name) !== undefined;

function getSearchFields(endpoint) {
  if (!declaresQueryParameter(endpoint, 'search')) return [];
  const fields = document.paths[`/api/v1${endpoint}`].get['x-search-fields'];
  if (!Array.isArray(fields) || fields.length === 0 || fields.some(field => typeof field !== 'string' || !field) ||
      new Set(fields).size !== fields.length) {
    throw new Error(`${endpoint} must declare non-empty, distinct x-search-fields in OpenAPI`);
  }
  return fields;
}

function getJsonRequestSchema(endpoint, method = 'post') {
  const operation = document.paths[`/api/v1${endpoint}`]?.[method];
  const schema = operation?.requestBody?.content?.['application/json']?.schema;
  if (!schema) throw new Error(`OpenAPI has no JSON ${method.toUpperCase()} request schema for ${endpoint}`);
  return resolve(schema);
}

function getFilterContracts(endpoint) {
  const filter = queryParameter(endpoint, 'filter');
  return Object.fromEntries(Object.entries(filter.schema.properties).map(([field, schema]) => {
    const variants = resolve(schema).oneOf.map(resolve);
    const operators = variants.find(variant => variant.type === 'object').properties;
    const value = { ...resolve(operators.eq) };
    // Use the first DateTimeValue format to select timestamp examples.
    value.format ??= value.anyOf?.[0]?.format;
    return [field, { value, operators }];
  }));
}

// Groups fields whose values the API parses in the same way. A presence filter
// such as has_audio is a boolean without in.
function filterType({ value, operators }) {
  if (value.enum) return 'enum';
  if (value.type === 'boolean' && !operators.in) return 'presence';
  if (value.maximum !== undefined) return 'bitmask';
  return value.format ?? value.type;
}

// Returns valid literals.
function filterExamples({ value }) {
  if (value.enum) return value.enum.map(String);
  if (value.format === 'date-time') return ['2024-01-01T00:00:00Z', '2024-12-31T23:59:59Z'];
  if (value.format === 'date') return ['2024-01-01', '2024-12-31'];
  if (value.type === 'boolean') return ['false', 'true'];
  if (value.maximum !== undefined) return ['0', '1'];
  return ['1', '999999'];
}

// Values a mapping stricter than the documented type would reject: a
// fraction for numbers, the maximum for bounded integers, and the other
// DateTimeValue spellings. They go with eq only, because in and between split
// on commas and would cut the comma fraction. The positive offset only
// arrives intact when the caller URL-encodes its plus sign.
function boundaryValues({ value }) {
  if (value.type === 'number') return ['1.5'];
  if (value.maximum !== undefined) return [String(value.maximum)];
  if (value.format === 'date-time') return [
    '2024-01-01T01:00:00+01:00',
    '2024-01-01T00:00:00.5Z',
    '2024-01-01 00:00:00',
    '2024-01-01 00:00:00.5',
    '2024-01-01 00:00:00,5',
    '2024-01-01'
  ];
  return [];
}

// Operators that follow the same code as eq, gte or in, so only everyCase tests
// them. Any other documented operator is tested for every field.
const SHARED_OPERATORS = ['ne', 'not', 'gt', 'lt', 'lte', 'between'];

// Returns [operator, raw] pairs. With everyCase they cover implicit equality
// ('') and every documented operator, alias, null value and timestamp spelling.
// Callers must URL-encode raw.
function validFilterCases(contract, everyCase) {
  const examples = filterExamples(contract);
  const [first] = examples;
  const cases = everyCase ? [['', first]] : [];
  for (const operator of Object.keys(contract.operators)) {
    if (!everyCase && SHARED_OPERATORS.includes(operator)) continue;
    if (operator === 'null') cases.push(['null', 'true'], ...(everyCase ? [['null', 'false']] : []));
    else if (operator === 'in') cases.push(['in', examples.join(',')]);
    else if (operator === 'between') cases.push(['between', `${first},${examples.at(-1)}`]);
    else cases.push([operator, first]);
  }
  if (everyCase || contract.value.format !== 'date-time') {
    for (const value of boundaryValues(contract)) cases.push(['eq', value]);
  }
  return cases;
}

// Returns an invalid literal, or undefined for unrestricted text.
function invalidFilterExample({ value }) {
  if (value.enum) return 'unknown';
  if (value.format === 'date-time') return '2024-01-01T25:00:00Z';
  if (value.format === 'date') return '2024-02-30';
  if (value.type === 'boolean') return 'yes';
  if (value.maximum !== undefined) return String(value.maximum + 1);
  if (value.type === 'number') return 'NaN';
  if (value.type === 'integer') return 'abc';
  return undefined;
}

function invalidFilterCases(contract, everyCase) {
  const { operators } = contract;
  const [valid] = filterExamples(contract);
  const invalid = invalidFilterExample(contract);
  const cases = [];
  if (invalid !== undefined) {
    const code = contract.value.enum
      ? 'invalid_choice'
      : contract.value.maximum !== undefined && Number(invalid) > contract.value.maximum
        ? 'out_of_range'
        : 'invalid_format';
    cases.push(['eq', invalid, code]);
    if (everyCase) {
      if (operators.in) cases.push(['in', `${valid},${invalid}`, code]);
      if (operators.between) cases.push(['between', `${valid},${invalid}`, code]);
      if (operators.band) cases.push(['band', invalid, code]);
    }
  }
  for (const [operator, raw] of [['like', '1'], ['in', `${valid},${valid}`], ['gte', valid], ['null', 'true']]) {
    if (!operators[operator]) cases.push([operator, raw, 'unsupported']);
  }
  return cases;
}

module.exports = {
  getSearchFields,
  declaresQueryParameter,
  getFilterContracts,
  getJsonRequestSchema,
  filterType,
  validFilterCases,
  invalidFilterCases
};
