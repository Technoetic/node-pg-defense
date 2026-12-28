'use strict';

// Whether a file holds tests, by its name alone. The report puts warnings in such files last, and the list
// of SQL-building places leaves the files out unless other code of the package loads them.
const FOLDER =
  /(?:^|\/)(?:__(?:tests?|specs?|mocks|e2e|fixtures)__|tests?|specs?|e2e|cypress|playwright|fixtures?|integration-tests?|benchmarks?)\//i;
const NAME = /(?:^|[./_-])(?:test|spec|e2e|stories)\.[cm]?[jt]sx?$/i;
// Frameworks that make a page or an address from the name of a file: app/tests/page.tsx is the page /tests.
const ROUTE = /(?:^|\/)(?:route|page|layout|\+[\w.-]+)\.[jt]sx?$/i;

const isTestFile = (file) => NAME.test(file) || (FOLDER.test(file) && !ROUTE.test(file));

module.exports = { isTestFile };
