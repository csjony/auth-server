'use strict';
// node --require ./demo/use-memory.cjs …: the server gets the in-memory database in place of Prisma's client.
const Module = require('node:module');
const resolve = Module._resolveFilename;
Module._resolveFilename = function (request, ...rest) {
  return request === '@prisma/client' ? require.resolve('./memory.cjs') : resolve.call(this, request, ...rest);
};
