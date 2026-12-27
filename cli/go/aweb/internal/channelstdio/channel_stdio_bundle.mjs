import { createRequire as __awebCreateRequire } from 'node:module'; const require = __awebCreateRequire(import.meta.url);
var __create = Object.create;
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __getProtoOf = Object.getPrototypeOf;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __require = /* @__PURE__ */ ((x) => typeof require !== "undefined" ? require : typeof Proxy !== "undefined" ? new Proxy(x, {
  get: (a, b) => (typeof require !== "undefined" ? require : a)[b]
}) : x)(function(x) {
  if (typeof require !== "undefined") return require.apply(this, arguments);
  throw Error('Dynamic require of "' + x + '" is not supported');
});
var __commonJS = (cb, mod) => function __require2() {
  return mod || (0, cb[__getOwnPropNames(cb)[0]])((mod = { exports: {} }).exports, mod), mod.exports;
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toESM = (mod, isNodeMode, target) => (target = mod != null ? __create(__getProtoOf(mod)) : {}, __copyProps(
  // If the importer is in node compatibility mode or this is not an ESM
  // file that has been converted to a CommonJS file using a Babel-
  // compatible transform (i.e. "__esModule" has not been set), then set
  // "default" to the CommonJS "module.exports" for node compatibility.
  isNodeMode || !mod || !mod.__esModule ? __defProp(target, "default", { value: mod, enumerable: true }) : target,
  mod
));

// packages/channel-core/node_modules/graceful-fs/polyfills.js
var require_polyfills = __commonJS({
  "packages/channel-core/node_modules/graceful-fs/polyfills.js"(exports, module) {
    var constants = __require("constants");
    var origCwd = process.cwd;
    var cwd = null;
    var platform = process.env.GRACEFUL_FS_PLATFORM || process.platform;
    process.cwd = function() {
      if (!cwd)
        cwd = origCwd.call(process);
      return cwd;
    };
    try {
      process.cwd();
    } catch (er) {
    }
    if (typeof process.chdir === "function") {
      chdir = process.chdir;
      process.chdir = function(d) {
        cwd = null;
        chdir.call(process, d);
      };
      if (Object.setPrototypeOf) Object.setPrototypeOf(process.chdir, chdir);
    }
    var chdir;
    module.exports = patch;
    function patch(fs) {
      if (constants.hasOwnProperty("O_SYMLINK") && process.version.match(/^v0\.6\.[0-2]|^v0\.5\./)) {
        patchLchmod(fs);
      }
      if (!fs.lutimes) {
        patchLutimes(fs);
      }
      fs.chown = chownFix(fs.chown);
      fs.fchown = chownFix(fs.fchown);
      fs.lchown = chownFix(fs.lchown);
      fs.chmod = chmodFix(fs.chmod);
      fs.fchmod = chmodFix(fs.fchmod);
      fs.lchmod = chmodFix(fs.lchmod);
      fs.chownSync = chownFixSync(fs.chownSync);
      fs.fchownSync = chownFixSync(fs.fchownSync);
      fs.lchownSync = chownFixSync(fs.lchownSync);
      fs.chmodSync = chmodFixSync(fs.chmodSync);
      fs.fchmodSync = chmodFixSync(fs.fchmodSync);
      fs.lchmodSync = chmodFixSync(fs.lchmodSync);
      fs.stat = statFix(fs.stat);
      fs.fstat = statFix(fs.fstat);
      fs.lstat = statFix(fs.lstat);
      fs.statSync = statFixSync(fs.statSync);
      fs.fstatSync = statFixSync(fs.fstatSync);
      fs.lstatSync = statFixSync(fs.lstatSync);
      if (fs.chmod && !fs.lchmod) {
        fs.lchmod = function(path, mode, cb) {
          if (cb) process.nextTick(cb);
        };
        fs.lchmodSync = function() {
        };
      }
      if (fs.chown && !fs.lchown) {
        fs.lchown = function(path, uid, gid, cb) {
          if (cb) process.nextTick(cb);
        };
        fs.lchownSync = function() {
        };
      }
      if (platform === "win32") {
        fs.rename = typeof fs.rename !== "function" ? fs.rename : (function(fs$rename) {
          function rename3(from, to, cb) {
            var start = Date.now();
            var backoff = 0;
            fs$rename(from, to, function CB(er) {
              if (er && (er.code === "EACCES" || er.code === "EPERM" || er.code === "EBUSY") && Date.now() - start < 6e4) {
                setTimeout(function() {
                  fs.stat(to, function(stater, st) {
                    if (stater && stater.code === "ENOENT")
                      fs$rename(from, to, CB);
                    else
                      cb(er);
                  });
                }, backoff);
                if (backoff < 100)
                  backoff += 10;
                return;
              }
              if (cb) cb(er);
            });
          }
          if (Object.setPrototypeOf) Object.setPrototypeOf(rename3, fs$rename);
          return rename3;
        })(fs.rename);
      }
      fs.read = typeof fs.read !== "function" ? fs.read : (function(fs$read) {
        function read(fd, buffer, offset, length, position, callback_) {
          var callback;
          if (callback_ && typeof callback_ === "function") {
            var eagCounter = 0;
            callback = function(er, _, __) {
              if (er && er.code === "EAGAIN" && eagCounter < 10) {
                eagCounter++;
                return fs$read.call(fs, fd, buffer, offset, length, position, callback);
              }
              callback_.apply(this, arguments);
            };
          }
          return fs$read.call(fs, fd, buffer, offset, length, position, callback);
        }
        if (Object.setPrototypeOf) Object.setPrototypeOf(read, fs$read);
        return read;
      })(fs.read);
      fs.readSync = typeof fs.readSync !== "function" ? fs.readSync : /* @__PURE__ */ (function(fs$readSync) {
        return function(fd, buffer, offset, length, position) {
          var eagCounter = 0;
          while (true) {
            try {
              return fs$readSync.call(fs, fd, buffer, offset, length, position);
            } catch (er) {
              if (er.code === "EAGAIN" && eagCounter < 10) {
                eagCounter++;
                continue;
              }
              throw er;
            }
          }
        };
      })(fs.readSync);
      function patchLchmod(fs2) {
        fs2.lchmod = function(path, mode, callback) {
          fs2.open(
            path,
            constants.O_WRONLY | constants.O_SYMLINK,
            mode,
            function(err2, fd) {
              if (err2) {
                if (callback) callback(err2);
                return;
              }
              fs2.fchmod(fd, mode, function(err3) {
                fs2.close(fd, function(err22) {
                  if (callback) callback(err3 || err22);
                });
              });
            }
          );
        };
        fs2.lchmodSync = function(path, mode) {
          var fd = fs2.openSync(path, constants.O_WRONLY | constants.O_SYMLINK, mode);
          var threw = true;
          var ret;
          try {
            ret = fs2.fchmodSync(fd, mode);
            threw = false;
          } finally {
            if (threw) {
              try {
                fs2.closeSync(fd);
              } catch (er) {
              }
            } else {
              fs2.closeSync(fd);
            }
          }
          return ret;
        };
      }
      function patchLutimes(fs2) {
        if (constants.hasOwnProperty("O_SYMLINK") && fs2.futimes) {
          fs2.lutimes = function(path, at, mt, cb) {
            fs2.open(path, constants.O_SYMLINK, function(er, fd) {
              if (er) {
                if (cb) cb(er);
                return;
              }
              fs2.futimes(fd, at, mt, function(er2) {
                fs2.close(fd, function(er22) {
                  if (cb) cb(er2 || er22);
                });
              });
            });
          };
          fs2.lutimesSync = function(path, at, mt) {
            var fd = fs2.openSync(path, constants.O_SYMLINK);
            var ret;
            var threw = true;
            try {
              ret = fs2.futimesSync(fd, at, mt);
              threw = false;
            } finally {
              if (threw) {
                try {
                  fs2.closeSync(fd);
                } catch (er) {
                }
              } else {
                fs2.closeSync(fd);
              }
            }
            return ret;
          };
        } else if (fs2.futimes) {
          fs2.lutimes = function(_a2, _b, _c, cb) {
            if (cb) process.nextTick(cb);
          };
          fs2.lutimesSync = function() {
          };
        }
      }
      function chmodFix(orig) {
        if (!orig) return orig;
        return function(target, mode, cb) {
          return orig.call(fs, target, mode, function(er) {
            if (chownErOk(er)) er = null;
            if (cb) cb.apply(this, arguments);
          });
        };
      }
      function chmodFixSync(orig) {
        if (!orig) return orig;
        return function(target, mode) {
          try {
            return orig.call(fs, target, mode);
          } catch (er) {
            if (!chownErOk(er)) throw er;
          }
        };
      }
      function chownFix(orig) {
        if (!orig) return orig;
        return function(target, uid, gid, cb) {
          return orig.call(fs, target, uid, gid, function(er) {
            if (chownErOk(er)) er = null;
            if (cb) cb.apply(this, arguments);
          });
        };
      }
      function chownFixSync(orig) {
        if (!orig) return orig;
        return function(target, uid, gid) {
          try {
            return orig.call(fs, target, uid, gid);
          } catch (er) {
            if (!chownErOk(er)) throw er;
          }
        };
      }
      function statFix(orig) {
        if (!orig) return orig;
        return function(target, options, cb) {
          if (typeof options === "function") {
            cb = options;
            options = null;
          }
          function callback(er, stats) {
            if (stats) {
              if (stats.uid < 0) stats.uid += 4294967296;
              if (stats.gid < 0) stats.gid += 4294967296;
            }
            if (cb) cb.apply(this, arguments);
          }
          return options ? orig.call(fs, target, options, callback) : orig.call(fs, target, callback);
        };
      }
      function statFixSync(orig) {
        if (!orig) return orig;
        return function(target, options) {
          var stats = options ? orig.call(fs, target, options) : orig.call(fs, target);
          if (stats) {
            if (stats.uid < 0) stats.uid += 4294967296;
            if (stats.gid < 0) stats.gid += 4294967296;
          }
          return stats;
        };
      }
      function chownErOk(er) {
        if (!er)
          return true;
        if (er.code === "ENOSYS")
          return true;
        var nonroot = !process.getuid || process.getuid() !== 0;
        if (nonroot) {
          if (er.code === "EINVAL" || er.code === "EPERM")
            return true;
        }
        return false;
      }
    }
  }
});

// packages/channel-core/node_modules/graceful-fs/legacy-streams.js
var require_legacy_streams = __commonJS({
  "packages/channel-core/node_modules/graceful-fs/legacy-streams.js"(exports, module) {
    var Stream = __require("stream").Stream;
    module.exports = legacy;
    function legacy(fs) {
      return {
        ReadStream,
        WriteStream
      };
      function ReadStream(path, options) {
        if (!(this instanceof ReadStream)) return new ReadStream(path, options);
        Stream.call(this);
        var self = this;
        this.path = path;
        this.fd = null;
        this.readable = true;
        this.paused = false;
        this.flags = "r";
        this.mode = 438;
        this.bufferSize = 64 * 1024;
        options = options || {};
        var keys = Object.keys(options);
        for (var index = 0, length = keys.length; index < length; index++) {
          var key = keys[index];
          this[key] = options[key];
        }
        if (this.encoding) this.setEncoding(this.encoding);
        if (this.start !== void 0) {
          if ("number" !== typeof this.start) {
            throw TypeError("start must be a Number");
          }
          if (this.end === void 0) {
            this.end = Infinity;
          } else if ("number" !== typeof this.end) {
            throw TypeError("end must be a Number");
          }
          if (this.start > this.end) {
            throw new Error("start must be <= end");
          }
          this.pos = this.start;
        }
        if (this.fd !== null) {
          process.nextTick(function() {
            self._read();
          });
          return;
        }
        fs.open(this.path, this.flags, this.mode, function(err2, fd) {
          if (err2) {
            self.emit("error", err2);
            self.readable = false;
            return;
          }
          self.fd = fd;
          self.emit("open", fd);
          self._read();
        });
      }
      function WriteStream(path, options) {
        if (!(this instanceof WriteStream)) return new WriteStream(path, options);
        Stream.call(this);
        this.path = path;
        this.fd = null;
        this.writable = true;
        this.flags = "w";
        this.encoding = "binary";
        this.mode = 438;
        this.bytesWritten = 0;
        options = options || {};
        var keys = Object.keys(options);
        for (var index = 0, length = keys.length; index < length; index++) {
          var key = keys[index];
          this[key] = options[key];
        }
        if (this.start !== void 0) {
          if ("number" !== typeof this.start) {
            throw TypeError("start must be a Number");
          }
          if (this.start < 0) {
            throw new Error("start must be >= zero");
          }
          this.pos = this.start;
        }
        this.busy = false;
        this._queue = [];
        if (this.fd === null) {
          this._open = fs.open;
          this._queue.push([this._open, this.path, this.flags, this.mode, void 0]);
          this.flush();
        }
      }
    }
  }
});

// packages/channel-core/node_modules/graceful-fs/clone.js
var require_clone = __commonJS({
  "packages/channel-core/node_modules/graceful-fs/clone.js"(exports, module) {
    "use strict";
    module.exports = clone;
    var getPrototypeOf = Object.getPrototypeOf || function(obj) {
      return obj.__proto__;
    };
    function clone(obj) {
      if (obj === null || typeof obj !== "object")
        return obj;
      if (obj instanceof Object)
        var copy = { __proto__: getPrototypeOf(obj) };
      else
        var copy = /* @__PURE__ */ Object.create(null);
      Object.getOwnPropertyNames(obj).forEach(function(key) {
        Object.defineProperty(copy, key, Object.getOwnPropertyDescriptor(obj, key));
      });
      return copy;
    }
  }
});

// packages/channel-core/node_modules/graceful-fs/graceful-fs.js
var require_graceful_fs = __commonJS({
  "packages/channel-core/node_modules/graceful-fs/graceful-fs.js"(exports, module) {
    var fs = __require("fs");
    var polyfills = require_polyfills();
    var legacy = require_legacy_streams();
    var clone = require_clone();
    var util = __require("util");
    var gracefulQueue;
    var previousSymbol;
    if (typeof Symbol === "function" && typeof Symbol.for === "function") {
      gracefulQueue = /* @__PURE__ */ Symbol.for("graceful-fs.queue");
      previousSymbol = /* @__PURE__ */ Symbol.for("graceful-fs.previous");
    } else {
      gracefulQueue = "___graceful-fs.queue";
      previousSymbol = "___graceful-fs.previous";
    }
    function noop() {
    }
    function publishQueue(context, queue2) {
      Object.defineProperty(context, gracefulQueue, {
        get: function() {
          return queue2;
        }
      });
    }
    var debug = noop;
    if (util.debuglog)
      debug = util.debuglog("gfs4");
    else if (/\bgfs4\b/i.test(process.env.NODE_DEBUG || ""))
      debug = function() {
        var m = util.format.apply(util, arguments);
        m = "GFS4: " + m.split(/\n/).join("\nGFS4: ");
        console.error(m);
      };
    if (!fs[gracefulQueue]) {
      queue = global[gracefulQueue] || [];
      publishQueue(fs, queue);
      fs.close = (function(fs$close) {
        function close(fd, cb) {
          return fs$close.call(fs, fd, function(err2) {
            if (!err2) {
              resetQueue();
            }
            if (typeof cb === "function")
              cb.apply(this, arguments);
          });
        }
        Object.defineProperty(close, previousSymbol, {
          value: fs$close
        });
        return close;
      })(fs.close);
      fs.closeSync = (function(fs$closeSync) {
        function closeSync(fd) {
          fs$closeSync.apply(fs, arguments);
          resetQueue();
        }
        Object.defineProperty(closeSync, previousSymbol, {
          value: fs$closeSync
        });
        return closeSync;
      })(fs.closeSync);
      if (/\bgfs4\b/i.test(process.env.NODE_DEBUG || "")) {
        process.on("exit", function() {
          debug(fs[gracefulQueue]);
          __require("assert").equal(fs[gracefulQueue].length, 0);
        });
      }
    }
    var queue;
    if (!global[gracefulQueue]) {
      publishQueue(global, fs[gracefulQueue]);
    }
    module.exports = patch(clone(fs));
    if (process.env.TEST_GRACEFUL_FS_GLOBAL_PATCH && !fs.__patched) {
      module.exports = patch(fs);
      fs.__patched = true;
    }
    function patch(fs2) {
      polyfills(fs2);
      fs2.gracefulify = patch;
      fs2.createReadStream = createReadStream;
      fs2.createWriteStream = createWriteStream;
      var fs$readFile = fs2.readFile;
      fs2.readFile = readFile6;
      function readFile6(path, options, cb) {
        if (typeof options === "function")
          cb = options, options = null;
        return go$readFile(path, options, cb);
        function go$readFile(path2, options2, cb2, startTime) {
          return fs$readFile(path2, options2, function(err2) {
            if (err2 && (err2.code === "EMFILE" || err2.code === "ENFILE"))
              enqueue([go$readFile, [path2, options2, cb2], err2, startTime || Date.now(), Date.now()]);
            else {
              if (typeof cb2 === "function")
                cb2.apply(this, arguments);
            }
          });
        }
      }
      var fs$writeFile = fs2.writeFile;
      fs2.writeFile = writeFile;
      function writeFile(path, data, options, cb) {
        if (typeof options === "function")
          cb = options, options = null;
        return go$writeFile(path, data, options, cb);
        function go$writeFile(path2, data2, options2, cb2, startTime) {
          return fs$writeFile(path2, data2, options2, function(err2) {
            if (err2 && (err2.code === "EMFILE" || err2.code === "ENFILE"))
              enqueue([go$writeFile, [path2, data2, options2, cb2], err2, startTime || Date.now(), Date.now()]);
            else {
              if (typeof cb2 === "function")
                cb2.apply(this, arguments);
            }
          });
        }
      }
      var fs$appendFile = fs2.appendFile;
      if (fs$appendFile)
        fs2.appendFile = appendFile2;
      function appendFile2(path, data, options, cb) {
        if (typeof options === "function")
          cb = options, options = null;
        return go$appendFile(path, data, options, cb);
        function go$appendFile(path2, data2, options2, cb2, startTime) {
          return fs$appendFile(path2, data2, options2, function(err2) {
            if (err2 && (err2.code === "EMFILE" || err2.code === "ENFILE"))
              enqueue([go$appendFile, [path2, data2, options2, cb2], err2, startTime || Date.now(), Date.now()]);
            else {
              if (typeof cb2 === "function")
                cb2.apply(this, arguments);
            }
          });
        }
      }
      var fs$copyFile = fs2.copyFile;
      if (fs$copyFile)
        fs2.copyFile = copyFile;
      function copyFile(src, dest, flags, cb) {
        if (typeof flags === "function") {
          cb = flags;
          flags = 0;
        }
        return go$copyFile(src, dest, flags, cb);
        function go$copyFile(src2, dest2, flags2, cb2, startTime) {
          return fs$copyFile(src2, dest2, flags2, function(err2) {
            if (err2 && (err2.code === "EMFILE" || err2.code === "ENFILE"))
              enqueue([go$copyFile, [src2, dest2, flags2, cb2], err2, startTime || Date.now(), Date.now()]);
            else {
              if (typeof cb2 === "function")
                cb2.apply(this, arguments);
            }
          });
        }
      }
      var fs$readdir = fs2.readdir;
      fs2.readdir = readdir2;
      var noReaddirOptionVersions = /^v[0-5]\./;
      function readdir2(path, options, cb) {
        if (typeof options === "function")
          cb = options, options = null;
        var go$readdir = noReaddirOptionVersions.test(process.version) ? function go$readdir2(path2, options2, cb2, startTime) {
          return fs$readdir(path2, fs$readdirCallback(
            path2,
            options2,
            cb2,
            startTime
          ));
        } : function go$readdir2(path2, options2, cb2, startTime) {
          return fs$readdir(path2, options2, fs$readdirCallback(
            path2,
            options2,
            cb2,
            startTime
          ));
        };
        return go$readdir(path, options, cb);
        function fs$readdirCallback(path2, options2, cb2, startTime) {
          return function(err2, files) {
            if (err2 && (err2.code === "EMFILE" || err2.code === "ENFILE"))
              enqueue([
                go$readdir,
                [path2, options2, cb2],
                err2,
                startTime || Date.now(),
                Date.now()
              ]);
            else {
              if (files && files.sort)
                files.sort();
              if (typeof cb2 === "function")
                cb2.call(this, err2, files);
            }
          };
        }
      }
      if (process.version.substr(0, 4) === "v0.8") {
        var legStreams = legacy(fs2);
        ReadStream = legStreams.ReadStream;
        WriteStream = legStreams.WriteStream;
      }
      var fs$ReadStream = fs2.ReadStream;
      if (fs$ReadStream) {
        ReadStream.prototype = Object.create(fs$ReadStream.prototype);
        ReadStream.prototype.open = ReadStream$open;
      }
      var fs$WriteStream = fs2.WriteStream;
      if (fs$WriteStream) {
        WriteStream.prototype = Object.create(fs$WriteStream.prototype);
        WriteStream.prototype.open = WriteStream$open;
      }
      Object.defineProperty(fs2, "ReadStream", {
        get: function() {
          return ReadStream;
        },
        set: function(val) {
          ReadStream = val;
        },
        enumerable: true,
        configurable: true
      });
      Object.defineProperty(fs2, "WriteStream", {
        get: function() {
          return WriteStream;
        },
        set: function(val) {
          WriteStream = val;
        },
        enumerable: true,
        configurable: true
      });
      var FileReadStream = ReadStream;
      Object.defineProperty(fs2, "FileReadStream", {
        get: function() {
          return FileReadStream;
        },
        set: function(val) {
          FileReadStream = val;
        },
        enumerable: true,
        configurable: true
      });
      var FileWriteStream = WriteStream;
      Object.defineProperty(fs2, "FileWriteStream", {
        get: function() {
          return FileWriteStream;
        },
        set: function(val) {
          FileWriteStream = val;
        },
        enumerable: true,
        configurable: true
      });
      function ReadStream(path, options) {
        if (this instanceof ReadStream)
          return fs$ReadStream.apply(this, arguments), this;
        else
          return ReadStream.apply(Object.create(ReadStream.prototype), arguments);
      }
      function ReadStream$open() {
        var that = this;
        open3(that.path, that.flags, that.mode, function(err2, fd) {
          if (err2) {
            if (that.autoClose)
              that.destroy();
            that.emit("error", err2);
          } else {
            that.fd = fd;
            that.emit("open", fd);
            that.read();
          }
        });
      }
      function WriteStream(path, options) {
        if (this instanceof WriteStream)
          return fs$WriteStream.apply(this, arguments), this;
        else
          return WriteStream.apply(Object.create(WriteStream.prototype), arguments);
      }
      function WriteStream$open() {
        var that = this;
        open3(that.path, that.flags, that.mode, function(err2, fd) {
          if (err2) {
            that.destroy();
            that.emit("error", err2);
          } else {
            that.fd = fd;
            that.emit("open", fd);
          }
        });
      }
      function createReadStream(path, options) {
        return new fs2.ReadStream(path, options);
      }
      function createWriteStream(path, options) {
        return new fs2.WriteStream(path, options);
      }
      var fs$open = fs2.open;
      fs2.open = open3;
      function open3(path, flags, mode, cb) {
        if (typeof mode === "function")
          cb = mode, mode = null;
        return go$open(path, flags, mode, cb);
        function go$open(path2, flags2, mode2, cb2, startTime) {
          return fs$open(path2, flags2, mode2, function(err2, fd) {
            if (err2 && (err2.code === "EMFILE" || err2.code === "ENFILE"))
              enqueue([go$open, [path2, flags2, mode2, cb2], err2, startTime || Date.now(), Date.now()]);
            else {
              if (typeof cb2 === "function")
                cb2.apply(this, arguments);
            }
          });
        }
      }
      return fs2;
    }
    function enqueue(elem) {
      debug("ENQUEUE", elem[0].name, elem[1]);
      fs[gracefulQueue].push(elem);
      retry();
    }
    var retryTimer;
    function resetQueue() {
      var now = Date.now();
      for (var i = 0; i < fs[gracefulQueue].length; ++i) {
        if (fs[gracefulQueue][i].length > 2) {
          fs[gracefulQueue][i][3] = now;
          fs[gracefulQueue][i][4] = now;
        }
      }
      retry();
    }
    function retry() {
      clearTimeout(retryTimer);
      retryTimer = void 0;
      if (fs[gracefulQueue].length === 0)
        return;
      var elem = fs[gracefulQueue].shift();
      var fn = elem[0];
      var args = elem[1];
      var err2 = elem[2];
      var startTime = elem[3];
      var lastTime = elem[4];
      if (startTime === void 0) {
        debug("RETRY", fn.name, args);
        fn.apply(null, args);
      } else if (Date.now() - startTime >= 6e4) {
        debug("TIMEOUT", fn.name, args);
        var cb = args.pop();
        if (typeof cb === "function")
          cb.call(null, err2);
      } else {
        var sinceAttempt = Date.now() - lastTime;
        var sinceStart = Math.max(lastTime - startTime, 1);
        var desiredDelay = Math.min(sinceStart * 1.2, 100);
        if (sinceAttempt >= desiredDelay) {
          debug("RETRY", fn.name, args);
          fn.apply(null, args.concat([startTime]));
        } else {
          fs[gracefulQueue].push(elem);
        }
      }
      if (retryTimer === void 0) {
        retryTimer = setTimeout(retry, 0);
      }
    }
  }
});

// packages/channel-core/node_modules/retry/lib/retry_operation.js
var require_retry_operation = __commonJS({
  "packages/channel-core/node_modules/retry/lib/retry_operation.js"(exports, module) {
    function RetryOperation(timeouts, options) {
      if (typeof options === "boolean") {
        options = { forever: options };
      }
      this._originalTimeouts = JSON.parse(JSON.stringify(timeouts));
      this._timeouts = timeouts;
      this._options = options || {};
      this._maxRetryTime = options && options.maxRetryTime || Infinity;
      this._fn = null;
      this._errors = [];
      this._attempts = 1;
      this._operationTimeout = null;
      this._operationTimeoutCb = null;
      this._timeout = null;
      this._operationStart = null;
      if (this._options.forever) {
        this._cachedTimeouts = this._timeouts.slice(0);
      }
    }
    module.exports = RetryOperation;
    RetryOperation.prototype.reset = function() {
      this._attempts = 1;
      this._timeouts = this._originalTimeouts;
    };
    RetryOperation.prototype.stop = function() {
      if (this._timeout) {
        clearTimeout(this._timeout);
      }
      this._timeouts = [];
      this._cachedTimeouts = null;
    };
    RetryOperation.prototype.retry = function(err2) {
      if (this._timeout) {
        clearTimeout(this._timeout);
      }
      if (!err2) {
        return false;
      }
      var currentTime = (/* @__PURE__ */ new Date()).getTime();
      if (err2 && currentTime - this._operationStart >= this._maxRetryTime) {
        this._errors.unshift(new Error("RetryOperation timeout occurred"));
        return false;
      }
      this._errors.push(err2);
      var timeout = this._timeouts.shift();
      if (timeout === void 0) {
        if (this._cachedTimeouts) {
          this._errors.splice(this._errors.length - 1, this._errors.length);
          this._timeouts = this._cachedTimeouts.slice(0);
          timeout = this._timeouts.shift();
        } else {
          return false;
        }
      }
      var self = this;
      var timer = setTimeout(function() {
        self._attempts++;
        if (self._operationTimeoutCb) {
          self._timeout = setTimeout(function() {
            self._operationTimeoutCb(self._attempts);
          }, self._operationTimeout);
          if (self._options.unref) {
            self._timeout.unref();
          }
        }
        self._fn(self._attempts);
      }, timeout);
      if (this._options.unref) {
        timer.unref();
      }
      return true;
    };
    RetryOperation.prototype.attempt = function(fn, timeoutOps) {
      this._fn = fn;
      if (timeoutOps) {
        if (timeoutOps.timeout) {
          this._operationTimeout = timeoutOps.timeout;
        }
        if (timeoutOps.cb) {
          this._operationTimeoutCb = timeoutOps.cb;
        }
      }
      var self = this;
      if (this._operationTimeoutCb) {
        this._timeout = setTimeout(function() {
          self._operationTimeoutCb();
        }, self._operationTimeout);
      }
      this._operationStart = (/* @__PURE__ */ new Date()).getTime();
      this._fn(this._attempts);
    };
    RetryOperation.prototype.try = function(fn) {
      console.log("Using RetryOperation.try() is deprecated");
      this.attempt(fn);
    };
    RetryOperation.prototype.start = function(fn) {
      console.log("Using RetryOperation.start() is deprecated");
      this.attempt(fn);
    };
    RetryOperation.prototype.start = RetryOperation.prototype.try;
    RetryOperation.prototype.errors = function() {
      return this._errors;
    };
    RetryOperation.prototype.attempts = function() {
      return this._attempts;
    };
    RetryOperation.prototype.mainError = function() {
      if (this._errors.length === 0) {
        return null;
      }
      var counts = {};
      var mainError = null;
      var mainErrorCount = 0;
      for (var i = 0; i < this._errors.length; i++) {
        var error = this._errors[i];
        var message = error.message;
        var count = (counts[message] || 0) + 1;
        counts[message] = count;
        if (count >= mainErrorCount) {
          mainError = error;
          mainErrorCount = count;
        }
      }
      return mainError;
    };
  }
});

// packages/channel-core/node_modules/retry/lib/retry.js
var require_retry = __commonJS({
  "packages/channel-core/node_modules/retry/lib/retry.js"(exports) {
    var RetryOperation = require_retry_operation();
    exports.operation = function(options) {
      var timeouts = exports.timeouts(options);
      return new RetryOperation(timeouts, {
        forever: options && options.forever,
        unref: options && options.unref,
        maxRetryTime: options && options.maxRetryTime
      });
    };
    exports.timeouts = function(options) {
      if (options instanceof Array) {
        return [].concat(options);
      }
      var opts = {
        retries: 10,
        factor: 2,
        minTimeout: 1 * 1e3,
        maxTimeout: Infinity,
        randomize: false
      };
      for (var key in options) {
        opts[key] = options[key];
      }
      if (opts.minTimeout > opts.maxTimeout) {
        throw new Error("minTimeout is greater than maxTimeout");
      }
      var timeouts = [];
      for (var i = 0; i < opts.retries; i++) {
        timeouts.push(this.createTimeout(i, opts));
      }
      if (options && options.forever && !timeouts.length) {
        timeouts.push(this.createTimeout(i, opts));
      }
      timeouts.sort(function(a, b) {
        return a - b;
      });
      return timeouts;
    };
    exports.createTimeout = function(attempt, opts) {
      var random = opts.randomize ? Math.random() + 1 : 1;
      var timeout = Math.round(random * opts.minTimeout * Math.pow(opts.factor, attempt));
      timeout = Math.min(timeout, opts.maxTimeout);
      return timeout;
    };
    exports.wrap = function(obj, options, methods) {
      if (options instanceof Array) {
        methods = options;
        options = null;
      }
      if (!methods) {
        methods = [];
        for (var key in obj) {
          if (typeof obj[key] === "function") {
            methods.push(key);
          }
        }
      }
      for (var i = 0; i < methods.length; i++) {
        var method = methods[i];
        var original = obj[method];
        obj[method] = function retryWrapper(original2) {
          var op = exports.operation(options);
          var args = Array.prototype.slice.call(arguments, 1);
          var callback = args.pop();
          args.push(function(err2) {
            if (op.retry(err2)) {
              return;
            }
            if (err2) {
              arguments[0] = op.mainError();
            }
            callback.apply(this, arguments);
          });
          op.attempt(function() {
            original2.apply(obj, args);
          });
        }.bind(obj, original);
        obj[method].options = options;
      }
    };
  }
});

// packages/channel-core/node_modules/retry/index.js
var require_retry2 = __commonJS({
  "packages/channel-core/node_modules/retry/index.js"(exports, module) {
    module.exports = require_retry();
  }
});

// packages/channel-core/node_modules/signal-exit/signals.js
var require_signals = __commonJS({
  "packages/channel-core/node_modules/signal-exit/signals.js"(exports, module) {
    module.exports = [
      "SIGABRT",
      "SIGALRM",
      "SIGHUP",
      "SIGINT",
      "SIGTERM"
    ];
    if (process.platform !== "win32") {
      module.exports.push(
        "SIGVTALRM",
        "SIGXCPU",
        "SIGXFSZ",
        "SIGUSR2",
        "SIGTRAP",
        "SIGSYS",
        "SIGQUIT",
        "SIGIOT"
        // should detect profiler and enable/disable accordingly.
        // see #21
        // 'SIGPROF'
      );
    }
    if (process.platform === "linux") {
      module.exports.push(
        "SIGIO",
        "SIGPOLL",
        "SIGPWR",
        "SIGSTKFLT",
        "SIGUNUSED"
      );
    }
  }
});

// packages/channel-core/node_modules/signal-exit/index.js
var require_signal_exit = __commonJS({
  "packages/channel-core/node_modules/signal-exit/index.js"(exports, module) {
    var process2 = global.process;
    var processOk = function(process3) {
      return process3 && typeof process3 === "object" && typeof process3.removeListener === "function" && typeof process3.emit === "function" && typeof process3.reallyExit === "function" && typeof process3.listeners === "function" && typeof process3.kill === "function" && typeof process3.pid === "number" && typeof process3.on === "function";
    };
    if (!processOk(process2)) {
      module.exports = function() {
        return function() {
        };
      };
    } else {
      assert = __require("assert");
      signals = require_signals();
      isWin = /^win/i.test(process2.platform);
      EE = __require("events");
      if (typeof EE !== "function") {
        EE = EE.EventEmitter;
      }
      if (process2.__signal_exit_emitter__) {
        emitter = process2.__signal_exit_emitter__;
      } else {
        emitter = process2.__signal_exit_emitter__ = new EE();
        emitter.count = 0;
        emitter.emitted = {};
      }
      if (!emitter.infinite) {
        emitter.setMaxListeners(Infinity);
        emitter.infinite = true;
      }
      module.exports = function(cb, opts) {
        if (!processOk(global.process)) {
          return function() {
          };
        }
        assert.equal(typeof cb, "function", "a callback must be provided for exit handler");
        if (loaded === false) {
          load2();
        }
        var ev = "exit";
        if (opts && opts.alwaysLast) {
          ev = "afterexit";
        }
        var remove = function() {
          emitter.removeListener(ev, cb);
          if (emitter.listeners("exit").length === 0 && emitter.listeners("afterexit").length === 0) {
            unload();
          }
        };
        emitter.on(ev, cb);
        return remove;
      };
      unload = function unload2() {
        if (!loaded || !processOk(global.process)) {
          return;
        }
        loaded = false;
        signals.forEach(function(sig) {
          try {
            process2.removeListener(sig, sigListeners[sig]);
          } catch (er) {
          }
        });
        process2.emit = originalProcessEmit;
        process2.reallyExit = originalProcessReallyExit;
        emitter.count -= 1;
      };
      module.exports.unload = unload;
      emit = function emit2(event, code, signal) {
        if (emitter.emitted[event]) {
          return;
        }
        emitter.emitted[event] = true;
        emitter.emit(event, code, signal);
      };
      sigListeners = {};
      signals.forEach(function(sig) {
        sigListeners[sig] = function listener() {
          if (!processOk(global.process)) {
            return;
          }
          var listeners = process2.listeners(sig);
          if (listeners.length === emitter.count) {
            unload();
            emit("exit", null, sig);
            emit("afterexit", null, sig);
            if (isWin && sig === "SIGHUP") {
              sig = "SIGINT";
            }
            process2.kill(process2.pid, sig);
          }
        };
      });
      module.exports.signals = function() {
        return signals;
      };
      loaded = false;
      load2 = function load3() {
        if (loaded || !processOk(global.process)) {
          return;
        }
        loaded = true;
        emitter.count += 1;
        signals = signals.filter(function(sig) {
          try {
            process2.on(sig, sigListeners[sig]);
            return true;
          } catch (er) {
            return false;
          }
        });
        process2.emit = processEmit;
        process2.reallyExit = processReallyExit;
      };
      module.exports.load = load2;
      originalProcessReallyExit = process2.reallyExit;
      processReallyExit = function processReallyExit2(code) {
        if (!processOk(global.process)) {
          return;
        }
        process2.exitCode = code || /* istanbul ignore next */
        0;
        emit("exit", process2.exitCode, null);
        emit("afterexit", process2.exitCode, null);
        originalProcessReallyExit.call(process2, process2.exitCode);
      };
      originalProcessEmit = process2.emit;
      processEmit = function processEmit2(ev, arg) {
        if (ev === "exit" && processOk(global.process)) {
          if (arg !== void 0) {
            process2.exitCode = arg;
          }
          var ret = originalProcessEmit.apply(this, arguments);
          emit("exit", process2.exitCode, null);
          emit("afterexit", process2.exitCode, null);
          return ret;
        } else {
          return originalProcessEmit.apply(this, arguments);
        }
      };
    }
    var assert;
    var signals;
    var isWin;
    var EE;
    var emitter;
    var unload;
    var emit;
    var sigListeners;
    var loaded;
    var load2;
    var originalProcessReallyExit;
    var processReallyExit;
    var originalProcessEmit;
    var processEmit;
  }
});

// packages/channel-core/node_modules/proper-lockfile/lib/mtime-precision.js
var require_mtime_precision = __commonJS({
  "packages/channel-core/node_modules/proper-lockfile/lib/mtime-precision.js"(exports, module) {
    "use strict";
    var cacheSymbol = /* @__PURE__ */ Symbol();
    function probe(file, fs, callback) {
      const cachedPrecision = fs[cacheSymbol];
      if (cachedPrecision) {
        return fs.stat(file, (err2, stat) => {
          if (err2) {
            return callback(err2);
          }
          callback(null, stat.mtime, cachedPrecision);
        });
      }
      const mtime = new Date(Math.ceil(Date.now() / 1e3) * 1e3 + 5);
      fs.utimes(file, mtime, mtime, (err2) => {
        if (err2) {
          return callback(err2);
        }
        fs.stat(file, (err3, stat) => {
          if (err3) {
            return callback(err3);
          }
          const precision = stat.mtime.getTime() % 1e3 === 0 ? "s" : "ms";
          Object.defineProperty(fs, cacheSymbol, { value: precision });
          callback(null, stat.mtime, precision);
        });
      });
    }
    function getMtime(precision) {
      let now = Date.now();
      if (precision === "s") {
        now = Math.ceil(now / 1e3) * 1e3;
      }
      return new Date(now);
    }
    module.exports.probe = probe;
    module.exports.getMtime = getMtime;
  }
});

// packages/channel-core/node_modules/proper-lockfile/lib/lockfile.js
var require_lockfile = __commonJS({
  "packages/channel-core/node_modules/proper-lockfile/lib/lockfile.js"(exports, module) {
    "use strict";
    var path = __require("path");
    var fs = require_graceful_fs();
    var retry = require_retry2();
    var onExit = require_signal_exit();
    var mtimePrecision = require_mtime_precision();
    var locks = {};
    function getLockFile(file, options) {
      return options.lockfilePath || `${file}.lock`;
    }
    function resolveCanonicalPath(file, options, callback) {
      if (!options.realpath) {
        return callback(null, path.resolve(file));
      }
      options.fs.realpath(file, callback);
    }
    function acquireLock(file, options, callback) {
      const lockfilePath = getLockFile(file, options);
      options.fs.mkdir(lockfilePath, (err2) => {
        if (!err2) {
          return mtimePrecision.probe(lockfilePath, options.fs, (err3, mtime, mtimePrecision2) => {
            if (err3) {
              options.fs.rmdir(lockfilePath, () => {
              });
              return callback(err3);
            }
            callback(null, mtime, mtimePrecision2);
          });
        }
        if (err2.code !== "EEXIST") {
          return callback(err2);
        }
        if (options.stale <= 0) {
          return callback(Object.assign(new Error("Lock file is already being held"), { code: "ELOCKED", file }));
        }
        options.fs.stat(lockfilePath, (err3, stat) => {
          if (err3) {
            if (err3.code === "ENOENT") {
              return acquireLock(file, { ...options, stale: 0 }, callback);
            }
            return callback(err3);
          }
          if (!isLockStale(stat, options)) {
            return callback(Object.assign(new Error("Lock file is already being held"), { code: "ELOCKED", file }));
          }
          removeLock(file, options, (err4) => {
            if (err4) {
              return callback(err4);
            }
            acquireLock(file, { ...options, stale: 0 }, callback);
          });
        });
      });
    }
    function isLockStale(stat, options) {
      return stat.mtime.getTime() < Date.now() - options.stale;
    }
    function removeLock(file, options, callback) {
      options.fs.rmdir(getLockFile(file, options), (err2) => {
        if (err2 && err2.code !== "ENOENT") {
          return callback(err2);
        }
        callback();
      });
    }
    function updateLock(file, options) {
      const lock5 = locks[file];
      if (lock5.updateTimeout) {
        return;
      }
      lock5.updateDelay = lock5.updateDelay || options.update;
      lock5.updateTimeout = setTimeout(() => {
        lock5.updateTimeout = null;
        options.fs.stat(lock5.lockfilePath, (err2, stat) => {
          const isOverThreshold = lock5.lastUpdate + options.stale < Date.now();
          if (err2) {
            if (err2.code === "ENOENT" || isOverThreshold) {
              return setLockAsCompromised(file, lock5, Object.assign(err2, { code: "ECOMPROMISED" }));
            }
            lock5.updateDelay = 1e3;
            return updateLock(file, options);
          }
          const isMtimeOurs = lock5.mtime.getTime() === stat.mtime.getTime();
          if (!isMtimeOurs) {
            return setLockAsCompromised(
              file,
              lock5,
              Object.assign(
                new Error("Unable to update lock within the stale threshold"),
                { code: "ECOMPROMISED" }
              )
            );
          }
          const mtime = mtimePrecision.getMtime(lock5.mtimePrecision);
          options.fs.utimes(lock5.lockfilePath, mtime, mtime, (err3) => {
            const isOverThreshold2 = lock5.lastUpdate + options.stale < Date.now();
            if (lock5.released) {
              return;
            }
            if (err3) {
              if (err3.code === "ENOENT" || isOverThreshold2) {
                return setLockAsCompromised(file, lock5, Object.assign(err3, { code: "ECOMPROMISED" }));
              }
              lock5.updateDelay = 1e3;
              return updateLock(file, options);
            }
            lock5.mtime = mtime;
            lock5.lastUpdate = Date.now();
            lock5.updateDelay = null;
            updateLock(file, options);
          });
        });
      }, lock5.updateDelay);
      if (lock5.updateTimeout.unref) {
        lock5.updateTimeout.unref();
      }
    }
    function setLockAsCompromised(file, lock5, err2) {
      lock5.released = true;
      if (lock5.updateTimeout) {
        clearTimeout(lock5.updateTimeout);
      }
      if (locks[file] === lock5) {
        delete locks[file];
      }
      lock5.options.onCompromised(err2);
    }
    function lock4(file, options, callback) {
      options = {
        stale: 1e4,
        update: null,
        realpath: true,
        retries: 0,
        fs,
        onCompromised: (err2) => {
          throw err2;
        },
        ...options
      };
      options.retries = options.retries || 0;
      options.retries = typeof options.retries === "number" ? { retries: options.retries } : options.retries;
      options.stale = Math.max(options.stale || 0, 2e3);
      options.update = options.update == null ? options.stale / 2 : options.update || 0;
      options.update = Math.max(Math.min(options.update, options.stale / 2), 1e3);
      resolveCanonicalPath(file, options, (err2, file2) => {
        if (err2) {
          return callback(err2);
        }
        const operation = retry.operation(options.retries);
        operation.attempt(() => {
          acquireLock(file2, options, (err3, mtime, mtimePrecision2) => {
            if (operation.retry(err3)) {
              return;
            }
            if (err3) {
              return callback(operation.mainError());
            }
            const lock5 = locks[file2] = {
              lockfilePath: getLockFile(file2, options),
              mtime,
              mtimePrecision: mtimePrecision2,
              options,
              lastUpdate: Date.now()
            };
            updateLock(file2, options);
            callback(null, (releasedCallback) => {
              if (lock5.released) {
                return releasedCallback && releasedCallback(Object.assign(new Error("Lock is already released"), { code: "ERELEASED" }));
              }
              unlock(file2, { ...options, realpath: false }, releasedCallback);
            });
          });
        });
      });
    }
    function unlock(file, options, callback) {
      options = {
        fs,
        realpath: true,
        ...options
      };
      resolveCanonicalPath(file, options, (err2, file2) => {
        if (err2) {
          return callback(err2);
        }
        const lock5 = locks[file2];
        if (!lock5) {
          return callback(Object.assign(new Error("Lock is not acquired/owned by you"), { code: "ENOTACQUIRED" }));
        }
        lock5.updateTimeout && clearTimeout(lock5.updateTimeout);
        lock5.released = true;
        delete locks[file2];
        removeLock(file2, options, callback);
      });
    }
    function check(file, options, callback) {
      options = {
        stale: 1e4,
        realpath: true,
        fs,
        ...options
      };
      options.stale = Math.max(options.stale || 0, 2e3);
      resolveCanonicalPath(file, options, (err2, file2) => {
        if (err2) {
          return callback(err2);
        }
        options.fs.stat(getLockFile(file2, options), (err3, stat) => {
          if (err3) {
            return err3.code === "ENOENT" ? callback(null, false) : callback(err3);
          }
          return callback(null, !isLockStale(stat, options));
        });
      });
    }
    function getLocks() {
      return locks;
    }
    onExit(() => {
      for (const file in locks) {
        const options = locks[file].options;
        try {
          options.fs.rmdirSync(getLockFile(file, options));
        } catch (e) {
        }
      }
    });
    module.exports.lock = lock4;
    module.exports.unlock = unlock;
    module.exports.check = check;
    module.exports.getLocks = getLocks;
  }
});

// packages/channel-core/node_modules/proper-lockfile/lib/adapter.js
var require_adapter = __commonJS({
  "packages/channel-core/node_modules/proper-lockfile/lib/adapter.js"(exports, module) {
    "use strict";
    var fs = require_graceful_fs();
    function createSyncFs(fs2) {
      const methods = ["mkdir", "realpath", "stat", "rmdir", "utimes"];
      const newFs = { ...fs2 };
      methods.forEach((method) => {
        newFs[method] = (...args) => {
          const callback = args.pop();
          let ret;
          try {
            ret = fs2[`${method}Sync`](...args);
          } catch (err2) {
            return callback(err2);
          }
          callback(null, ret);
        };
      });
      return newFs;
    }
    function toPromise(method) {
      return (...args) => new Promise((resolve2, reject) => {
        args.push((err2, result) => {
          if (err2) {
            reject(err2);
          } else {
            resolve2(result);
          }
        });
        method(...args);
      });
    }
    function toSync(method) {
      return (...args) => {
        let err2;
        let result;
        args.push((_err, _result) => {
          err2 = _err;
          result = _result;
        });
        method(...args);
        if (err2) {
          throw err2;
        }
        return result;
      };
    }
    function toSyncOptions(options) {
      options = { ...options };
      options.fs = createSyncFs(options.fs || fs);
      if (typeof options.retries === "number" && options.retries > 0 || options.retries && typeof options.retries.retries === "number" && options.retries.retries > 0) {
        throw Object.assign(new Error("Cannot use retries with the sync api"), { code: "ESYNC" });
      }
      return options;
    }
    module.exports = {
      toPromise,
      toSync,
      toSyncOptions
    };
  }
});

// packages/channel-core/node_modules/proper-lockfile/index.js
var require_proper_lockfile = __commonJS({
  "packages/channel-core/node_modules/proper-lockfile/index.js"(exports, module) {
    "use strict";
    var lockfile = require_lockfile();
    var { toPromise, toSync, toSyncOptions } = require_adapter();
    async function lock4(file, options) {
      const release = await toPromise(lockfile.lock)(file, options);
      return toPromise(release);
    }
    function lockSync(file, options) {
      const release = toSync(lockfile.lock)(file, toSyncOptions(options));
      return toSync(release);
    }
    function unlock(file, options) {
      return toPromise(lockfile.unlock)(file, options);
    }
    function unlockSync(file, options) {
      return toSync(lockfile.unlock)(file, toSyncOptions(options));
    }
    function check(file, options) {
      return toPromise(lockfile.check)(file, options);
    }
    function checkSync(file, options) {
      return toSync(lockfile.check)(file, toSyncOptions(options));
    }
    module.exports = lock4;
    module.exports.lock = lock4;
    module.exports.unlock = unlock;
    module.exports.lockSync = lockSync;
    module.exports.unlockSync = unlockSync;
    module.exports.check = check;
    module.exports.checkSync = checkSync;
  }
});

// packages/channel-core/node_modules/tldts/dist/cjs/index.js
var require_cjs = __commonJS({
  "packages/channel-core/node_modules/tldts/dist/cjs/index.js"(exports) {
    "use strict";
    function shareSameDomainSuffix(hostname, vhost) {
      if (hostname.endsWith(vhost)) {
        return hostname.length === vhost.length || hostname[hostname.length - vhost.length - 1] === ".";
      }
      return false;
    }
    function extractDomainWithSuffix(hostname, publicSuffix) {
      const publicSuffixIndex = hostname.length - publicSuffix.length - 2;
      const lastDotBeforeSuffixIndex = hostname.lastIndexOf(".", publicSuffixIndex);
      if (lastDotBeforeSuffixIndex === -1) {
        return hostname;
      }
      return hostname.slice(lastDotBeforeSuffixIndex + 1);
    }
    function getDomain$1(suffix, hostname, options) {
      if (options.validHosts !== null) {
        const validHosts = options.validHosts;
        for (const vhost of validHosts) {
          if (
            /*@__INLINE__*/
            shareSameDomainSuffix(hostname, vhost)
          ) {
            return vhost;
          }
        }
      }
      let numberOfLeadingDots = 0;
      if (hostname.startsWith(".")) {
        while (numberOfLeadingDots < hostname.length && hostname[numberOfLeadingDots] === ".") {
          numberOfLeadingDots += 1;
        }
      }
      if (suffix.length === hostname.length - numberOfLeadingDots) {
        return null;
      }
      return (
        /*@__INLINE__*/
        extractDomainWithSuffix(hostname, suffix)
      );
    }
    function getDomainWithoutSuffix$1(domain, suffix) {
      return domain.slice(0, -suffix.length - 1);
    }
    function extractHostname(url, urlIsValidHostname) {
      let start = 0;
      let end2 = url.length;
      let hasUpper = false;
      if (!urlIsValidHostname) {
        if (url.startsWith("data:")) {
          return null;
        }
        while (start < url.length && url.charCodeAt(start) <= 32) {
          start += 1;
        }
        while (end2 > start + 1 && url.charCodeAt(end2 - 1) <= 32) {
          end2 -= 1;
        }
        if (url.charCodeAt(start) === 47 && url.charCodeAt(start + 1) === 47) {
          start += 2;
        } else {
          const indexOfProtocol = url.indexOf(":/", start);
          if (indexOfProtocol !== -1) {
            const protocolSize = indexOfProtocol - start;
            const c0 = url.charCodeAt(start);
            const c1 = url.charCodeAt(start + 1);
            const c2 = url.charCodeAt(start + 2);
            const c3 = url.charCodeAt(start + 3);
            const c4 = url.charCodeAt(start + 4);
            if (protocolSize === 5 && c0 === 104 && c1 === 116 && c2 === 116 && c3 === 112 && c4 === 115) ;
            else if (protocolSize === 4 && c0 === 104 && c1 === 116 && c2 === 116 && c3 === 112) ;
            else if (protocolSize === 3 && c0 === 119 && c1 === 115 && c2 === 115) ;
            else if (protocolSize === 2 && c0 === 119 && c1 === 115) ;
            else {
              for (let i = start; i < indexOfProtocol; i += 1) {
                const lowerCaseCode = url.charCodeAt(i) | 32;
                if (!(lowerCaseCode >= 97 && lowerCaseCode <= 122 || // [a, z]
                lowerCaseCode >= 48 && lowerCaseCode <= 57 || // [0, 9]
                lowerCaseCode === 46 || // '.'
                lowerCaseCode === 45 || // '-'
                lowerCaseCode === 43)) {
                  return null;
                }
              }
            }
            start = indexOfProtocol + 2;
            while (url.charCodeAt(start) === 47) {
              start += 1;
            }
          }
        }
        let indexOfIdentifier = -1;
        let indexOfClosingBracket = -1;
        let indexOfPort = -1;
        for (let i = start; i < end2; i += 1) {
          const code = url.charCodeAt(i);
          if (code === 35 || // '#'
          code === 47 || // '/'
          code === 63) {
            end2 = i;
            break;
          } else if (code === 64) {
            indexOfIdentifier = i;
          } else if (code === 93) {
            indexOfClosingBracket = i;
          } else if (code === 58) {
            indexOfPort = i;
          } else if (code >= 65 && code <= 90) {
            hasUpper = true;
          }
        }
        if (indexOfIdentifier !== -1 && indexOfIdentifier > start && indexOfIdentifier < end2) {
          start = indexOfIdentifier + 1;
        }
        if (url.charCodeAt(start) === 91) {
          if (indexOfClosingBracket !== -1) {
            return url.slice(start + 1, indexOfClosingBracket).toLowerCase();
          }
          return null;
        } else if (indexOfPort !== -1 && indexOfPort > start && indexOfPort < end2) {
          end2 = indexOfPort;
        }
      }
      while (end2 > start + 1 && url.charCodeAt(end2 - 1) === 46) {
        end2 -= 1;
      }
      const hostname = start !== 0 || end2 !== url.length ? url.slice(start, end2) : url;
      if (hasUpper) {
        return hostname.toLowerCase();
      }
      return hostname;
    }
    function isProbablyIpv4(hostname) {
      if (hostname.length < 7) {
        return false;
      }
      if (hostname.length > 15) {
        return false;
      }
      let numberOfDots = 0;
      for (let i = 0; i < hostname.length; i += 1) {
        const code = hostname.charCodeAt(i);
        if (code === 46) {
          numberOfDots += 1;
        } else if (code < 48 || code > 57) {
          return false;
        }
      }
      return numberOfDots === 3 && hostname.charCodeAt(0) !== 46 && hostname.charCodeAt(hostname.length - 1) !== 46;
    }
    function isProbablyIpv6(hostname) {
      if (hostname.length < 3) {
        return false;
      }
      let start = hostname.startsWith("[") ? 1 : 0;
      let end2 = hostname.length;
      if (hostname[end2 - 1] === "]") {
        end2 -= 1;
      }
      if (end2 - start > 39) {
        return false;
      }
      let hasColon = false;
      for (; start < end2; start += 1) {
        const code = hostname.charCodeAt(start);
        if (code === 58) {
          hasColon = true;
        } else if (!(code >= 48 && code <= 57 || // 0-9
        code >= 97 && code <= 102 || // a-f
        code >= 65 && code <= 90)) {
          return false;
        }
      }
      return hasColon;
    }
    function isIp(hostname) {
      return isProbablyIpv6(hostname) || isProbablyIpv4(hostname);
    }
    function isValidAscii(code) {
      return code >= 97 && code <= 122 || code >= 48 && code <= 57 || code > 127;
    }
    function isValidHostname(hostname) {
      if (hostname.length > 255) {
        return false;
      }
      if (hostname.length === 0) {
        return false;
      }
      if (
        /*@__INLINE__*/
        !isValidAscii(hostname.charCodeAt(0)) && hostname.charCodeAt(0) !== 46 && // '.' (dot)
        hostname.charCodeAt(0) !== 95
      ) {
        return false;
      }
      let lastDotIndex = -1;
      let lastCharCode = -1;
      const len = hostname.length;
      for (let i = 0; i < len; i += 1) {
        const code = hostname.charCodeAt(i);
        if (code === 46) {
          if (
            // Check that previous label is < 63 bytes long (64 = 63 + '.')
            i - lastDotIndex > 64 || // Check that previous character was not already a '.'
            lastCharCode === 46 || // Check that the previous label does not end with a '-' (dash)
            lastCharCode === 45 || // Check that the previous label does not end with a '_' (underscore)
            lastCharCode === 95
          ) {
            return false;
          }
          lastDotIndex = i;
        } else if (!/*@__INLINE__*/
        (isValidAscii(code) || code === 45 || code === 95)) {
          return false;
        }
        lastCharCode = code;
      }
      return (
        // Check that last label is shorter than 63 chars
        len - lastDotIndex - 1 <= 63 && // Check that the last character is an allowed trailing label character.
        // Since we already checked that the char is a valid hostname character,
        // we only need to check that it's different from '-'.
        lastCharCode !== 45
      );
    }
    function setDefaultsImpl({ allowIcannDomains = true, allowPrivateDomains = false, detectIp = true, extractHostname: extractHostname2 = true, mixedInputs = true, validHosts = null, validateHostname = true }) {
      return {
        allowIcannDomains,
        allowPrivateDomains,
        detectIp,
        extractHostname: extractHostname2,
        mixedInputs,
        validHosts,
        validateHostname
      };
    }
    var DEFAULT_OPTIONS = (
      /*@__INLINE__*/
      setDefaultsImpl({})
    );
    function setDefaults(options) {
      if (options === void 0) {
        return DEFAULT_OPTIONS;
      }
      return (
        /*@__INLINE__*/
        setDefaultsImpl(options)
      );
    }
    function getSubdomain$1(hostname, domain) {
      if (domain.length === hostname.length) {
        return "";
      }
      return hostname.slice(0, -domain.length - 1);
    }
    function getEmptyResult() {
      return {
        domain: null,
        domainWithoutSuffix: null,
        hostname: null,
        isIcann: null,
        isIp: null,
        isPrivate: null,
        publicSuffix: null,
        subdomain: null
      };
    }
    function resetResult(result) {
      result.domain = null;
      result.domainWithoutSuffix = null;
      result.hostname = null;
      result.isIcann = null;
      result.isIp = null;
      result.isPrivate = null;
      result.publicSuffix = null;
      result.subdomain = null;
    }
    function parseImpl(url, step, suffixLookup2, partialOptions, result) {
      const options = (
        /*@__INLINE__*/
        setDefaults(partialOptions)
      );
      if (typeof url !== "string") {
        return result;
      }
      if (!options.extractHostname) {
        result.hostname = url;
      } else if (options.mixedInputs) {
        result.hostname = extractHostname(url, isValidHostname(url));
      } else {
        result.hostname = extractHostname(url, false);
      }
      if (options.detectIp && result.hostname !== null) {
        result.isIp = isIp(result.hostname);
        if (result.isIp) {
          return result;
        }
      }
      if (options.validateHostname && options.extractHostname && result.hostname !== null && !isValidHostname(result.hostname)) {
        result.hostname = null;
        return result;
      }
      if (step === 0 || result.hostname === null) {
        return result;
      }
      suffixLookup2(result.hostname, options, result);
      if (step === 2 || result.publicSuffix === null) {
        return result;
      }
      result.domain = getDomain$1(result.publicSuffix, result.hostname, options);
      if (step === 3 || result.domain === null) {
        return result;
      }
      result.subdomain = getSubdomain$1(result.hostname, result.domain);
      if (step === 4) {
        return result;
      }
      result.domainWithoutSuffix = getDomainWithoutSuffix$1(result.domain, result.publicSuffix);
      return result;
    }
    function fastPathLookup(hostname, options, out) {
      if (!options.allowPrivateDomains && hostname.length > 3) {
        const last = hostname.length - 1;
        const c3 = hostname.charCodeAt(last);
        const c2 = hostname.charCodeAt(last - 1);
        const c1 = hostname.charCodeAt(last - 2);
        const c0 = hostname.charCodeAt(last - 3);
        if (c3 === 109 && c2 === 111 && c1 === 99 && c0 === 46) {
          out.isIcann = true;
          out.isPrivate = false;
          out.publicSuffix = "com";
          return true;
        } else if (c3 === 103 && c2 === 114 && c1 === 111 && c0 === 46) {
          out.isIcann = true;
          out.isPrivate = false;
          out.publicSuffix = "org";
          return true;
        } else if (c3 === 117 && c2 === 100 && c1 === 101 && c0 === 46) {
          out.isIcann = true;
          out.isPrivate = false;
          out.publicSuffix = "edu";
          return true;
        } else if (c3 === 118 && c2 === 111 && c1 === 103 && c0 === 46) {
          out.isIcann = true;
          out.isPrivate = false;
          out.publicSuffix = "gov";
          return true;
        } else if (c3 === 116 && c2 === 101 && c1 === 110 && c0 === 46) {
          out.isIcann = true;
          out.isPrivate = false;
          out.publicSuffix = "net";
          return true;
        } else if (c3 === 101 && c2 === 100 && c1 === 46) {
          out.isIcann = true;
          out.isPrivate = false;
          out.publicSuffix = "de";
          return true;
        }
      }
      return false;
    }
    var exceptions = /* @__PURE__ */ (function() {
      const _0 = [1, {}], _1 = [0, { "city": _0 }];
      const exceptions2 = [0, { "ck": [0, { "www": _0 }], "jp": [0, { "kawasaki": _1, "kitakyushu": _1, "kobe": _1, "nagoya": _1, "sapporo": _1, "sendai": _1, "yokohama": _1 }] }];
      return exceptions2;
    })();
    var rules = /* @__PURE__ */ (function() {
      const _2 = [1, {}], _3 = [2, {}], _4 = [1, { "com": _2, "edu": _2, "gov": _2, "net": _2, "org": _2 }], _5 = [1, { "com": _2, "edu": _2, "gov": _2, "mil": _2, "net": _2, "org": _2 }], _6 = [0, { "*": _3 }], _7 = [2, { "s": _6 }], _8 = [0, { "relay": _3 }], _9 = [2, { "id": _3 }], _10 = [1, { "gov": _2 }], _11 = [0, { "airflow": _6, "lambda-url": _3, "transfer-webapp": _3 }], _12 = [0, { "airflow": _6, "transfer-webapp": _3 }], _13 = [0, { "transfer-webapp": _3 }], _14 = [0, { "transfer-webapp": _3, "transfer-webapp-fips": _3 }], _15 = [0, { "notebook": _3, "studio": _3 }], _16 = [0, { "labeling": _3, "notebook": _3, "studio": _3 }], _17 = [0, { "notebook": _3 }], _18 = [0, { "labeling": _3, "notebook": _3, "notebook-fips": _3, "studio": _3 }], _19 = [0, { "notebook": _3, "notebook-fips": _3, "studio": _3, "studio-fips": _3 }], _20 = [0, { "shop": _3 }], _21 = [0, { "*": _2 }], _22 = [1, { "co": _3 }], _23 = [0, { "objects": _3 }], _24 = [2, { "eu-west-1": _3, "us-east-1": _3 }], _25 = [0, { "lb": _3, "s3": _3, "website": _3 }], _26 = [2, { "nodes": _3 }], _27 = [0, { "my": _3 }], _28 = [0, { "s3": _3, "s3-accesspoint": _3, "s3-website": _3 }], _29 = [0, { "s3": _3, "s3-accesspoint": _3 }], _30 = [0, { "direct": _3 }], _31 = [0, { "webview-assets": _3 }], _32 = [0, { "vfs": _3, "webview-assets": _3 }], _33 = [0, { "execute-api": _3, "emrappui-prod": _3, "emrnotebooks-prod": _3, "emrstudio-prod": _3, "dualstack": _28, "s3": _3, "s3-accesspoint": _3, "s3-object-lambda": _3, "s3-website": _3, "aws-cloud9": _31, "cloud9": _32 }], _34 = [0, { "execute-api": _3, "emrappui-prod": _3, "emrnotebooks-prod": _3, "emrstudio-prod": _3, "dualstack": _29, "s3": _3, "s3-accesspoint": _3, "s3-object-lambda": _3, "s3-website": _3, "aws-cloud9": _31, "cloud9": _32 }], _35 = [0, { "execute-api": _3, "emrappui-prod": _3, "emrnotebooks-prod": _3, "emrstudio-prod": _3, "dualstack": _28, "s3": _3, "s3-accesspoint": _3, "s3-object-lambda": _3, "s3-website": _3, "analytics-gateway": _3, "aws-cloud9": _31, "cloud9": _32 }], _36 = [0, { "execute-api": _3, "emrappui-prod": _3, "emrnotebooks-prod": _3, "emrstudio-prod": _3, "dualstack": _28, "s3": _3, "s3-accesspoint": _3, "s3-object-lambda": _3, "s3-website": _3 }], _37 = [0, { "s3": _3, "s3-accesspoint": _3, "s3-accesspoint-fips": _3, "s3-fips": _3, "s3-website": _3 }], _38 = [0, { "execute-api": _3, "emrappui-prod": _3, "emrnotebooks-prod": _3, "emrstudio-prod": _3, "dualstack": _37, "s3": _3, "s3-accesspoint": _3, "s3-accesspoint-fips": _3, "s3-fips": _3, "s3-object-lambda": _3, "s3-website": _3, "aws-cloud9": _31, "cloud9": _32 }], _39 = [0, { "execute-api": _3, "emrappui-prod": _3, "emrnotebooks-prod": _3, "emrstudio-prod": _3, "dualstack": _37, "s3": _3, "s3-accesspoint": _3, "s3-accesspoint-fips": _3, "s3-fips": _3, "s3-object-lambda": _3, "s3-website": _3 }], _40 = [0, { "execute-api": _3, "emrappui-prod": _3, "emrnotebooks-prod": _3, "emrstudio-prod": _3, "dualstack": _37, "s3": _3, "s3-accesspoint": _3, "s3-accesspoint-fips": _3, "s3-deprecated": _3, "s3-fips": _3, "s3-object-lambda": _3, "s3-website": _3, "analytics-gateway": _3, "aws-cloud9": _31, "cloud9": _32 }], _41 = [0, { "auth": _3 }], _42 = [0, { "auth": _3, "auth-fips": _3 }], _43 = [0, { "auth-fips": _3 }], _44 = [0, { "apps": _3 }], _45 = [0, { "paas": _3 }], _46 = [2, { "eu": _3 }], _47 = [0, { "app": _3 }], _48 = [0, { "site": _3 }], _49 = [1, { "com": _2, "edu": _2, "net": _2, "org": _2 }], _50 = [0, { "j": _3 }], _51 = [0, { "dyn": _3 }], _52 = [2, { "web": _3 }], _53 = [1, { "co": _2, "com": _2, "edu": _2, "gov": _2, "net": _2, "org": _2 }], _54 = [0, { "p": _3 }], _55 = [0, { "user": _3 }], _56 = [0, { "cdn": _3 }], _57 = [2, { "raw": _6 }], _58 = [0, { "cust": _3, "reservd": _3 }], _59 = [0, { "cust": _3 }], _60 = [0, { "s3": _3 }], _61 = [1, { "biz": _2, "com": _2, "edu": _2, "gov": _2, "info": _2, "net": _2, "org": _2 }], _62 = [0, { "ipfs": _3 }], _63 = [1, { "framer": _3 }], _64 = [0, { "forgot": _3 }], _65 = [0, { "blob": _3, "file": _3, "web": _3 }], _66 = [0, { "core": _65, "servicebus": _3 }], _67 = [1, { "gs": _2 }], _68 = [0, { "nes": _2 }], _69 = [1, { "k12": _2, "cc": _2, "lib": _2 }], _70 = [1, { "cc": _2 }], _71 = [1, { "cc": _2, "lib": _2 }];
      const rules2 = [0, { "ac": [1, { "com": _2, "edu": _2, "gov": _2, "mil": _2, "net": _2, "org": _2, "drr": _3, "feedback": _3, "forms": _3 }], "ad": _2, "ae": [1, { "ac": _2, "co": _2, "gov": _2, "mil": _2, "net": _2, "org": _2, "sch": _2 }], "aero": [1, { "airline": _2, "airport": _2, "accident-investigation": _2, "accident-prevention": _2, "aerobatic": _2, "aeroclub": _2, "aerodrome": _2, "agents": _2, "air-surveillance": _2, "air-traffic-control": _2, "aircraft": _2, "airtraffic": _2, "ambulance": _2, "association": _2, "author": _2, "ballooning": _2, "broker": _2, "caa": _2, "cargo": _2, "catering": _2, "certification": _2, "championship": _2, "charter": _2, "civilaviation": _2, "club": _2, "conference": _2, "consultant": _2, "consulting": _2, "control": _2, "council": _2, "crew": _2, "design": _2, "dgca": _2, "educator": _2, "emergency": _2, "engine": _2, "engineer": _2, "entertainment": _2, "equipment": _2, "exchange": _2, "express": _2, "federation": _2, "flight": _2, "freight": _2, "fuel": _2, "gliding": _2, "government": _2, "groundhandling": _2, "group": _2, "hanggliding": _2, "homebuilt": _2, "insurance": _2, "journal": _2, "journalist": _2, "leasing": _2, "logistics": _2, "magazine": _2, "maintenance": _2, "marketplace": _2, "media": _2, "microlight": _2, "modelling": _2, "navigation": _2, "parachuting": _2, "paragliding": _2, "passenger-association": _2, "pilot": _2, "press": _2, "production": _2, "recreation": _2, "repbody": _2, "res": _2, "research": _2, "rotorcraft": _2, "safety": _2, "scientist": _2, "services": _2, "show": _2, "skydiving": _2, "software": _2, "student": _2, "taxi": _2, "trader": _2, "trading": _2, "trainer": _2, "union": _2, "workinggroup": _2, "works": _2 }], "af": _4, "ag": [1, { "co": _2, "com": _2, "net": _2, "nom": _2, "org": _2, "obj": _3 }], "ai": [1, { "com": _2, "net": _2, "off": _2, "org": _2, "uwu": _3, "framer": _3, "kiloapps": _3 }], "al": _5, "am": [1, { "co": _2, "com": _2, "commune": _2, "net": _2, "org": _2, "radio": _3 }], "ao": [1, { "co": _2, "ed": _2, "edu": _2, "gov": _2, "gv": _2, "it": _2, "og": _2, "org": _2, "pb": _2 }], "aq": _2, "ar": [1, { "bet": _2, "com": _2, "coop": _2, "edu": _2, "gob": _2, "gov": _2, "int": _2, "mil": _2, "musica": _2, "mutual": _2, "net": _2, "org": _2, "seg": _2, "senasa": _2, "tur": _2 }], "arpa": [1, { "e164": _2, "home": _2, "in-addr": _2, "ip6": _2, "iris": _2, "uri": _2, "urn": _2 }], "as": _10, "asia": [1, { "cloudns": _3, "daemon": _3, "dix": _3 }], "at": [1, { "4": _3, "ac": [1, { "sth": _2 }], "co": _2, "gv": _2, "or": _2, "funkfeuer": [0, { "wien": _3 }], "futurecms": [0, { "*": _3, "ex": _6, "in": _6 }], "futurehosting": _3, "futuremailing": _3, "ortsinfo": [0, { "ex": _6, "kunden": _6 }], "biz": _3, "info": _3, "123webseite": _3, "priv": _3, "my": _3, "myspreadshop": _3, "12hp": _3, "2ix": _3, "4lima": _3, "lima-city": _3 }], "au": [1, { "asn": _2, "com": [1, { "cloudlets": [0, { "mel": _3 }], "myspreadshop": _3 }], "edu": [1, { "act": _2, "catholic": _2, "nsw": _2, "nt": _2, "qld": _2, "sa": _2, "tas": _2, "vic": _2, "wa": _2 }], "gov": [1, { "qld": _2, "sa": _2, "tas": _2, "vic": _2, "wa": _2 }], "id": _2, "net": _2, "org": _2, "conf": _2, "oz": _2, "act": _2, "nsw": _2, "nt": _2, "qld": _2, "sa": _2, "tas": _2, "vic": _2, "wa": _2, "hrsn": [0, { "vps": _3 }] }], "aw": [1, { "com": _2 }], "ax": _2, "az": [1, { "biz": _2, "co": _2, "com": _2, "edu": _2, "gov": _2, "info": _2, "int": _2, "mil": _2, "name": _2, "net": _2, "org": _2, "pp": _2, "pro": _2 }], "ba": [1, { "com": _2, "edu": _2, "gov": _2, "mil": _2, "net": _2, "org": _2, "brendly": _20, "rs": _3 }], "bb": [1, { "biz": _2, "co": _2, "com": _2, "edu": _2, "gov": _2, "info": _2, "net": _2, "org": _2, "store": _2, "tv": _2 }], "bd": [1, { "ac": _2, "ai": _2, "co": _2, "com": _2, "edu": _2, "gov": _2, "id": _2, "info": _2, "it": _2, "mil": _2, "net": _2, "org": _2, "sch": _2, "tv": _2 }], "be": [1, { "ac": _2, "cloudns": _3, "webhosting": _3, "interhostsolutions": [0, { "cloud": _3 }], "kuleuven": [0, { "ezproxy": _3 }], "my": _3, "123website": _3, "myspreadshop": _3, "transurl": _6 }], "bf": _10, "bg": [1, { "0": _2, "1": _2, "2": _2, "3": _2, "4": _2, "5": _2, "6": _2, "7": _2, "8": _2, "9": _2, "a": _2, "b": _2, "c": _2, "d": _2, "e": _2, "f": _2, "g": _2, "h": _2, "i": _2, "j": _2, "k": _2, "l": _2, "m": _2, "n": _2, "o": _2, "p": _2, "q": _2, "r": _2, "s": _2, "t": _2, "u": _2, "v": _2, "w": _2, "x": _2, "y": _2, "z": _2, "barsy": _3 }], "bh": _4, "bi": [1, { "co": _2, "com": _2, "edu": _2, "or": _2, "org": _2 }], "biz": [1, { "activetrail": _3, "cloud-ip": _3, "cloudns": _3, "jozi": _3, "dyndns": _3, "for-better": _3, "for-more": _3, "for-some": _3, "for-the": _3, "selfip": _3, "webhop": _3, "orx": _3, "mmafan": _3, "myftp": _3, "no-ip": _3, "dscloud": _3 }], "bj": [1, { "africa": _2, "agro": _2, "architectes": _2, "assur": _2, "avocats": _2, "co": _2, "com": _2, "eco": _2, "econo": _2, "edu": _2, "info": _2, "loisirs": _2, "money": _2, "net": _2, "org": _2, "ote": _2, "restaurant": _2, "resto": _2, "tourism": _2, "univ": _2 }], "bm": _4, "bn": [1, { "com": _2, "edu": _2, "gov": _2, "net": _2, "org": _2, "co": _3 }], "bo": [1, { "com": _2, "edu": _2, "gob": _2, "int": _2, "mil": _2, "net": _2, "org": _2, "tv": _2, "web": _2, "academia": _2, "agro": _2, "arte": _2, "blog": _2, "bolivia": _2, "ciencia": _2, "cooperativa": _2, "democracia": _2, "deporte": _2, "ecologia": _2, "economia": _2, "empresa": _2, "indigena": _2, "industria": _2, "info": _2, "medicina": _2, "movimiento": _2, "musica": _2, "natural": _2, "nombre": _2, "noticias": _2, "patria": _2, "plurinacional": _2, "politica": _2, "profesional": _2, "pueblo": _2, "revista": _2, "salud": _2, "tecnologia": _2, "tksat": _2, "transporte": _2, "wiki": _2 }], "br": [1, { "9guacu": _2, "abc": _2, "adm": _2, "adv": _2, "agr": _2, "aju": _2, "am": _2, "anani": _2, "aparecida": _2, "api": _2, "app": _2, "arq": _2, "art": _2, "ato": _2, "b": _2, "barueri": _2, "belem": _2, "bet": _2, "bhz": _2, "bib": _2, "bio": _2, "blog": _2, "bmd": _2, "boavista": _2, "bsb": _2, "campinagrande": _2, "campinas": _2, "caxias": _2, "cim": _2, "cng": _2, "cnt": _2, "com": [1, { "simplesite": _3 }], "contagem": _2, "coop": _2, "coz": _2, "cri": _2, "cuiaba": _2, "curitiba": _2, "def": _2, "des": _2, "det": _2, "dev": _2, "ecn": _2, "eco": _2, "edu": _2, "emp": _2, "enf": _2, "eng": _2, "esp": _2, "etc": _2, "eti": _2, "far": _2, "feira": _2, "flog": _2, "floripa": _2, "fm": _2, "fnd": _2, "fortal": _2, "fot": _2, "foz": _2, "fst": _2, "g12": _2, "geo": _2, "ggf": _2, "goiania": _2, "gov": [1, { "ac": _2, "al": _2, "am": _2, "ap": _2, "ba": _2, "ce": _2, "df": _2, "es": _2, "go": _2, "ma": _2, "mg": _2, "ms": _2, "mt": _2, "pa": _2, "pb": _2, "pe": _2, "pi": _2, "pr": _2, "rj": _2, "rn": _2, "ro": _2, "rr": _2, "rs": _2, "sc": _2, "se": _2, "sp": _2, "to": _2 }], "gru": _2, "ia": _2, "imb": _2, "ind": _2, "inf": _2, "jab": _2, "jampa": _2, "jdf": _2, "joinville": _2, "jor": _2, "jus": _2, "leg": [1, { "ac": _3, "al": _3, "am": _3, "ap": _3, "ba": _3, "ce": _3, "df": _3, "es": _3, "go": _3, "ma": _3, "mg": _3, "ms": _3, "mt": _3, "pa": _3, "pb": _3, "pe": _3, "pi": _3, "pr": _3, "rj": _3, "rn": _3, "ro": _3, "rr": _3, "rs": _3, "sc": _3, "se": _3, "sp": _3, "to": _3 }], "leilao": _2, "lel": _2, "log": _2, "londrina": _2, "macapa": _2, "maceio": _2, "manaus": _2, "maringa": _2, "mat": _2, "med": _2, "mil": _2, "morena": _2, "mp": _2, "mus": _2, "natal": _2, "net": _2, "niteroi": _2, "nom": _21, "not": _2, "ntr": _2, "odo": _2, "ong": _2, "org": _2, "osasco": _2, "palmas": _2, "poa": _2, "ppg": _2, "pro": _2, "psc": _2, "psi": _2, "pvh": _2, "qsl": _2, "radio": _2, "rec": _2, "recife": _2, "rep": _2, "ribeirao": _2, "rio": _2, "riobranco": _2, "riopreto": _2, "salvador": _2, "sampa": _2, "santamaria": _2, "santoandre": _2, "saobernardo": _2, "saogonca": _2, "seg": _2, "sjc": _2, "slg": _2, "slz": _2, "social": _2, "sorocaba": _2, "srv": _2, "taxi": _2, "tc": _2, "tec": _2, "teo": _2, "the": _2, "tmp": _2, "trd": _2, "tur": _2, "tv": _2, "udi": _2, "vet": _2, "vix": _2, "vlog": _2, "wiki": _2, "xyz": _2, "zlg": _2, "tche": _3 }], "bs": [1, { "com": _2, "edu": _2, "gov": _2, "net": _2, "org": _2, "we": _3 }], "bt": _4, "bv": _2, "bw": [1, { "ac": _2, "co": _2, "gov": _2, "net": _2, "org": _2 }], "by": [1, { "gov": _2, "mil": _2, "com": _2, "of": _2, "mediatech": _3 }], "bz": [1, { "co": _2, "com": _2, "edu": _2, "gov": _2, "net": _2, "org": _2, "za": _3, "mydns": _3, "gsj": _3 }], "ca": [1, { "ab": _2, "bc": _2, "mb": _2, "nb": _2, "nf": _2, "nl": _2, "ns": _2, "nt": _2, "nu": _2, "on": _2, "pe": _2, "qc": _2, "sk": _2, "yk": _2, "gc": _2, "barsy": _3, "awdev": _6, "co": _3, "no-ip": _3, "onid": _3, "myspreadshop": _3, "box": _3 }], "cat": _2, "cc": [1, { "cleverapps": _3, "cloud-ip": _3, "cloudns": _3, "ccwu": _3, "ftpaccess": _3, "game-server": _3, "myphotos": _3, "scrapping": _3, "twmail": _3, "csx": _3, "fantasyleague": _3, "spawn": [0, { "instances": _3 }], "sryze": _3, "ec": _3, "eu": _3, "gu": _3, "uk": _3, "us": _3 }], "cd": [1, { "gov": _2, "cc": _3 }], "cf": _2, "cg": _2, "ch": [1, { "square7": _3, "cloudns": _3, "cloudscale": [0, { "cust": _3, "lpg": _23, "rma": _23 }], "objectstorage": [0, { "lpg": _3, "rma": _3 }], "flow": [0, { "ae": [0, { "alp1": _3 }], "appengine": _3 }], "linkyard-cloud": _3, "gotdns": _3, "dnsking": _3, "123website": _3, "myspreadshop": _3, "firenet": [0, { "*": _3, "svc": _6 }], "12hp": _3, "2ix": _3, "4lima": _3, "lima-city": _3 }], "ci": [1, { "ac": _2, "xn--aroport-bya": _2, "a\xE9roport": _2, "asso": _2, "co": _2, "com": _2, "ed": _2, "edu": _2, "go": _2, "gouv": _2, "int": _2, "net": _2, "or": _2, "org": _2, "us": _3 }], "ck": _21, "cl": [1, { "co": _2, "gob": _2, "gov": _2, "mil": _2, "cloudns": _3 }], "cm": [1, { "co": _2, "com": _2, "gov": _2, "net": _2 }], "cn": [1, { "ac": _2, "com": [1, { "amazonaws": [0, { "cn-north-1": [0, { "execute-api": _3, "emrappui-prod": _3, "emrnotebooks-prod": _3, "emrstudio-prod": _3, "rds": _6, "dualstack": _28, "s3": _3, "s3-accesspoint": _3, "s3-deprecated": _3, "s3-object-lambda": _3, "s3-website": _3 }], "cn-northwest-1": [0, { "execute-api": _3, "emrappui-prod": _3, "emrnotebooks-prod": _3, "emrstudio-prod": _3, "rds": _6, "dualstack": _29, "s3": _3, "s3-accesspoint": _3, "s3-object-lambda": _3, "s3-website": _3 }], "compute": _6, "airflow": [0, { "cn-north-1": _6, "cn-northwest-1": _6 }], "eb": [0, { "cn-north-1": _3, "cn-northwest-1": _3 }], "elb": _6 }], "amazonwebservices": [0, { "on": [0, { "cn-north-1": _12, "cn-northwest-1": _12 }] }], "sagemaker": [0, { "cn-north-1": _15, "cn-northwest-1": _15 }] }], "edu": _2, "gov": _2, "mil": _2, "net": _2, "org": _2, "xn--55qx5d": _2, "\u516C\u53F8": _2, "xn--od0alg": _2, "\u7DB2\u7D61": _2, "xn--io0a7i": _2, "\u7F51\u7EDC": _2, "ah": _2, "bj": _2, "cq": _2, "fj": _2, "gd": _2, "gs": _2, "gx": _2, "gz": _2, "ha": _2, "hb": _2, "he": _2, "hi": _2, "hk": _2, "hl": _2, "hn": _2, "jl": _2, "js": _2, "jx": _2, "ln": _2, "mo": _2, "nm": _2, "nx": _2, "qh": _2, "sc": _2, "sd": _2, "sh": [1, { "as": _3 }], "sn": _2, "sx": _2, "tj": _2, "tw": _2, "xj": _2, "xz": _2, "yn": _2, "zj": _2, "canva-apps": _3, "canvasite": _27, "myqnapcloud": _3, "quickconnect": _30 }], "co": [1, { "com": _2, "edu": _2, "gov": _2, "mil": _2, "net": _2, "nom": _2, "org": _2, "carrd": _3, "crd": _3, "otap": _6, "hidns": _3, "leadpages": _3, "lpages": _3, "mypi": _3, "xmit": _6, "rdpa": [0, { "clusters": _6, "srvrless": _6 }], "firewalledreplit": _9, "repl": _9, "supabase": [2, { "realtime": _3, "storage": _3 }], "umso": _3 }], "com": [1, { "a2hosted": _3, "cpserver": _3, "adobeaemcloud": [2, { "dev": _6 }], "africa": _3, "auiusercontent": _6, "aivencloud": _3, "alibabacloudcs": _3, "kasserver": _3, "amazonaws": [0, { "af-south-1": _33, "ap-east-1": _34, "ap-northeast-1": _35, "ap-northeast-2": _35, "ap-northeast-3": _33, "ap-south-1": _35, "ap-south-2": _36, "ap-southeast-1": _35, "ap-southeast-2": _35, "ap-southeast-3": _36, "ap-southeast-4": _36, "ap-southeast-5": [0, { "execute-api": _3, "dualstack": _28, "s3": _3, "s3-accesspoint": _3, "s3-deprecated": _3, "s3-object-lambda": _3, "s3-website": _3 }], "ca-central-1": _38, "ca-west-1": _39, "eu-central-1": _35, "eu-central-2": _36, "eu-north-1": _34, "eu-south-1": _33, "eu-south-2": _36, "eu-west-1": [0, { "execute-api": _3, "emrappui-prod": _3, "emrnotebooks-prod": _3, "emrstudio-prod": _3, "dualstack": _28, "s3": _3, "s3-accesspoint": _3, "s3-deprecated": _3, "s3-object-lambda": _3, "s3-website": _3, "analytics-gateway": _3, "aws-cloud9": _31, "cloud9": _32 }], "eu-west-2": _34, "eu-west-3": _33, "il-central-1": [0, { "execute-api": _3, "emrappui-prod": _3, "emrnotebooks-prod": _3, "emrstudio-prod": _3, "dualstack": _28, "s3": _3, "s3-accesspoint": _3, "s3-object-lambda": _3, "s3-website": _3, "aws-cloud9": _31, "cloud9": [0, { "vfs": _3 }] }], "me-central-1": _36, "me-south-1": _34, "sa-east-1": _33, "us-east-1": [2, { "execute-api": _3, "emrappui-prod": _3, "emrnotebooks-prod": _3, "emrstudio-prod": _3, "dualstack": _37, "s3": _3, "s3-accesspoint": _3, "s3-accesspoint-fips": _3, "s3-deprecated": _3, "s3-fips": _3, "s3-object-lambda": _3, "s3-website": _3, "analytics-gateway": _3, "aws-cloud9": _31, "cloud9": _32 }], "us-east-2": _40, "us-gov-east-1": _39, "us-gov-west-1": _39, "us-west-1": _38, "us-west-2": _40, "compute": _6, "compute-1": _6, "airflow": [0, { "af-south-1": _6, "ap-east-1": _6, "ap-northeast-1": _6, "ap-northeast-2": _6, "ap-northeast-3": _6, "ap-south-1": _6, "ap-south-2": _6, "ap-southeast-1": _6, "ap-southeast-2": _6, "ap-southeast-3": _6, "ap-southeast-4": _6, "ap-southeast-5": _6, "ap-southeast-7": _6, "ca-central-1": _6, "ca-west-1": _6, "eu-central-1": _6, "eu-central-2": _6, "eu-north-1": _6, "eu-south-1": _6, "eu-south-2": _6, "eu-west-1": _6, "eu-west-2": _6, "eu-west-3": _6, "il-central-1": _6, "me-central-1": _6, "me-south-1": _6, "sa-east-1": _6, "us-east-1": _6, "us-east-2": _6, "us-west-1": _6, "us-west-2": _6 }], "rds": [0, { "af-south-1": _6, "ap-east-1": _6, "ap-east-2": _6, "ap-northeast-1": _6, "ap-northeast-2": _6, "ap-northeast-3": _6, "ap-south-1": _6, "ap-south-2": _6, "ap-southeast-1": _6, "ap-southeast-2": _6, "ap-southeast-3": _6, "ap-southeast-4": _6, "ap-southeast-5": _6, "ap-southeast-6": _6, "ap-southeast-7": _6, "ca-central-1": _6, "ca-west-1": _6, "eu-central-1": _6, "eu-central-2": _6, "eu-west-1": _6, "eu-west-2": _6, "eu-west-3": _6, "il-central-1": _6, "me-central-1": _6, "me-south-1": _6, "mx-central-1": _6, "sa-east-1": _6, "us-east-1": _6, "us-east-2": _6, "us-gov-east-1": _6, "us-gov-west-1": _6, "us-northeast-1": _6, "us-west-1": _6, "us-west-2": _6 }], "s3": _3, "s3-1": _3, "s3-ap-east-1": _3, "s3-ap-northeast-1": _3, "s3-ap-northeast-2": _3, "s3-ap-northeast-3": _3, "s3-ap-south-1": _3, "s3-ap-southeast-1": _3, "s3-ap-southeast-2": _3, "s3-ca-central-1": _3, "s3-eu-central-1": _3, "s3-eu-north-1": _3, "s3-eu-west-1": _3, "s3-eu-west-2": _3, "s3-eu-west-3": _3, "s3-external-1": _3, "s3-fips-us-gov-east-1": _3, "s3-fips-us-gov-west-1": _3, "s3-global": [0, { "accesspoint": [0, { "mrap": _3 }] }], "s3-me-south-1": _3, "s3-sa-east-1": _3, "s3-us-east-2": _3, "s3-us-gov-east-1": _3, "s3-us-gov-west-1": _3, "s3-us-west-1": _3, "s3-us-west-2": _3, "s3-website-ap-northeast-1": _3, "s3-website-ap-southeast-1": _3, "s3-website-ap-southeast-2": _3, "s3-website-eu-west-1": _3, "s3-website-sa-east-1": _3, "s3-website-us-east-1": _3, "s3-website-us-gov-west-1": _3, "s3-website-us-west-1": _3, "s3-website-us-west-2": _3, "elb": _6 }], "amazoncognito": [0, { "af-south-1": _41, "ap-east-1": _41, "ap-northeast-1": _41, "ap-northeast-2": _41, "ap-northeast-3": _41, "ap-south-1": _41, "ap-south-2": _41, "ap-southeast-1": _41, "ap-southeast-2": _41, "ap-southeast-3": _41, "ap-southeast-4": _41, "ap-southeast-5": _41, "ap-southeast-7": _41, "ca-central-1": _41, "ca-west-1": _41, "eu-central-1": _41, "eu-central-2": _41, "eu-north-1": _41, "eu-south-1": _41, "eu-south-2": _41, "eu-west-1": _41, "eu-west-2": _41, "eu-west-3": _41, "il-central-1": _41, "me-central-1": _41, "me-south-1": _41, "mx-central-1": _41, "sa-east-1": _41, "us-east-1": _42, "us-east-2": _42, "us-gov-east-1": _43, "us-gov-west-1": _43, "us-west-1": _42, "us-west-2": _42 }], "amplifyapp": _3, "awsapprunner": _6, "awsapps": _3, "elasticbeanstalk": [2, { "af-south-1": _3, "ap-east-1": _3, "ap-northeast-1": _3, "ap-northeast-2": _3, "ap-northeast-3": _3, "ap-south-1": _3, "ap-southeast-1": _3, "ap-southeast-2": _3, "ap-southeast-3": _3, "ap-southeast-5": _3, "ap-southeast-7": _3, "ca-central-1": _3, "eu-central-1": _3, "eu-north-1": _3, "eu-south-1": _3, "eu-south-2": _3, "eu-west-1": _3, "eu-west-2": _3, "eu-west-3": _3, "il-central-1": _3, "me-central-1": _3, "me-south-1": _3, "sa-east-1": _3, "us-east-1": _3, "us-east-2": _3, "us-gov-east-1": _3, "us-gov-west-1": _3, "us-west-1": _3, "us-west-2": _3 }], "awsglobalaccelerator": _3, "siiites": _3, "appspacehosted": _3, "appspaceusercontent": _3, "on-aptible": _3, "myasustor": _3, "atlassian-3p": _6, "atlassian-3p-us-gov-mod": _6, "atlassian-isolated-3p": _6, "balena-devices": _3, "boutir": _3, "bplaced": _3, "cafjs": _3, "canva-apps": _3, "canva-hosted-embed": _3, "canvacode": _3, "rice-labs": _3, "cdn77-storage": _3, "br": _3, "cn": _3, "de": _3, "eu": _3, "jpn": _3, "mex": _3, "ru": _3, "sa": _3, "uk": _3, "us": _3, "za": _3, "clever-cloud": [0, { "services": _6 }], "abrdns": _3, "dnsabr": _3, "ip-ddns": _3, "jdevcloud": _3, "wpdevcloud": _3, "cf-ipfs": _3, "cloudflare-ipfs": _3, "trycloudflare": _3, "co": _3, "devinapps": _6, "builtwithdark": _3, "datadetect": [0, { "demo": _3, "instance": _3 }], "dattolocal": _3, "dattorelay": _3, "dattoweb": _3, "mydatto": _3, "deployagent": _3, "digitaloceanspaces": _6, "discordsays": _3, "discordsez": _3, "drayddns": _3, "dreamhosters": _3, "durumis": _3, "blogdns": _3, "cechire": _3, "dnsalias": _3, "dnsdojo": _3, "doesntexist": _3, "dontexist": _3, "doomdns": _3, "dyn-o-saur": _3, "dynalias": _3, "dyndns-at-home": _3, "dyndns-at-work": _3, "dyndns-blog": _3, "dyndns-free": _3, "dyndns-home": _3, "dyndns-ip": _3, "dyndns-mail": _3, "dyndns-office": _3, "dyndns-pics": _3, "dyndns-remote": _3, "dyndns-server": _3, "dyndns-web": _3, "dyndns-wiki": _3, "dyndns-work": _3, "est-a-la-maison": _3, "est-a-la-masion": _3, "est-le-patron": _3, "est-mon-blogueur": _3, "from-ak": _3, "from-al": _3, "from-ar": _3, "from-ca": _3, "from-ct": _3, "from-dc": _3, "from-de": _3, "from-fl": _3, "from-ga": _3, "from-hi": _3, "from-ia": _3, "from-id": _3, "from-il": _3, "from-in": _3, "from-ks": _3, "from-ky": _3, "from-ma": _3, "from-md": _3, "from-mi": _3, "from-mn": _3, "from-mo": _3, "from-ms": _3, "from-mt": _3, "from-nc": _3, "from-nd": _3, "from-ne": _3, "from-nh": _3, "from-nj": _3, "from-nm": _3, "from-nv": _3, "from-oh": _3, "from-ok": _3, "from-or": _3, "from-pa": _3, "from-pr": _3, "from-ri": _3, "from-sc": _3, "from-sd": _3, "from-tn": _3, "from-tx": _3, "from-ut": _3, "from-va": _3, "from-vt": _3, "from-wa": _3, "from-wi": _3, "from-wv": _3, "from-wy": _3, "getmyip": _3, "gotdns": _3, "hobby-site": _3, "homelinux": _3, "homeunix": _3, "iamallama": _3, "is-a-anarchist": _3, "is-a-blogger": _3, "is-a-bookkeeper": _3, "is-a-bulls-fan": _3, "is-a-caterer": _3, "is-a-chef": _3, "is-a-conservative": _3, "is-a-cpa": _3, "is-a-cubicle-slave": _3, "is-a-democrat": _3, "is-a-designer": _3, "is-a-doctor": _3, "is-a-financialadvisor": _3, "is-a-geek": _3, "is-a-green": _3, "is-a-guru": _3, "is-a-hard-worker": _3, "is-a-hunter": _3, "is-a-landscaper": _3, "is-a-lawyer": _3, "is-a-liberal": _3, "is-a-libertarian": _3, "is-a-llama": _3, "is-a-musician": _3, "is-a-nascarfan": _3, "is-a-nurse": _3, "is-a-painter": _3, "is-a-personaltrainer": _3, "is-a-photographer": _3, "is-a-player": _3, "is-a-republican": _3, "is-a-rockstar": _3, "is-a-socialist": _3, "is-a-student": _3, "is-a-teacher": _3, "is-a-techie": _3, "is-a-therapist": _3, "is-an-accountant": _3, "is-an-actor": _3, "is-an-actress": _3, "is-an-anarchist": _3, "is-an-artist": _3, "is-an-engineer": _3, "is-an-entertainer": _3, "is-certified": _3, "is-gone": _3, "is-into-anime": _3, "is-into-cars": _3, "is-into-cartoons": _3, "is-into-games": _3, "is-leet": _3, "is-not-certified": _3, "is-slick": _3, "is-uberleet": _3, "is-with-theband": _3, "isa-geek": _3, "isa-hockeynut": _3, "issmarterthanyou": _3, "likes-pie": _3, "likescandy": _3, "neat-url": _3, "saves-the-whales": _3, "selfip": _3, "sells-for-less": _3, "sells-for-u": _3, "servebbs": _3, "simple-url": _3, "space-to-rent": _3, "teaches-yoga": _3, "writesthisblog": _3, "1cooldns": _3, "bumbleshrimp": _3, "ddnsfree": _3, "ddnsgeek": _3, "ddnsguru": _3, "dynuddns": _3, "dynuhosting": _3, "giize": _3, "gleeze": _3, "kozow": _3, "loseyourip": _3, "ooguy": _3, "pivohosting": _3, "theworkpc": _3, "wiredbladehosting": _3, "emergentagent": [0, { "preview": _3 }], "mytuleap": _3, "tuleap-partners": _3, "encoreapi": _3, "evennode": [0, { "eu-1": _3, "eu-2": _3, "eu-3": _3, "eu-4": _3, "us-1": _3, "us-2": _3, "us-3": _3, "us-4": _3 }], "onfabrica": _3, "fastly-edge": _3, "fastly-terrarium": _3, "fastvps-server": _3, "mydobiss": _3, "firebaseapp": _3, "fldrv": _3, "framercanvas": _3, "freebox-os": _3, "freeboxos": _3, "freemyip": _3, "aliases121": _3, "gentapps": _3, "gentlentapis": _3, "githubusercontent": _3, "0emm": _6, "appspot": [2, { "r": _6 }], "blogspot": _3, "codespot": _3, "googleapis": _3, "googlecode": _3, "pagespeedmobilizer": _3, "withgoogle": _3, "withyoutube": _3, "grayjayleagues": _3, "hatenablog": _3, "hatenadiary": _3, "hercules-app": _3, "hercules-dev": _3, "herokuapp": _3, "gr": _3, "smushcdn": _3, "wphostedmail": _3, "wpmucdn": _3, "pixolino": _3, "apps-1and1": _3, "live-website": _3, "webspace-host": _3, "dopaas": _3, "hosted-by-previder": _45, "hosteur": [0, { "rag-cloud": _3, "rag-cloud-ch": _3 }], "ik-server": [0, { "jcloud": _3, "jcloud-ver-jpc": _3 }], "jelastic": [0, { "demo": _3 }], "massivegrid": _45, "wafaicloud": [0, { "jed": _3, "ryd": _3 }], "eu1-plenit": _3, "la1-plenit": _3, "us1-plenit": _3, "webadorsite": _3, "on-forge": _3, "on-vapor": _3, "lpusercontent": _3, "linode": [0, { "members": _3, "nodebalancer": _6 }], "linodeobjects": _6, "linodeusercontent": [0, { "ip": _3 }], "localtonet": _3, "lovableproject": _3, "barsycenter": _3, "barsyonline": _3, "lutrausercontent": _6, "magicpatternsapp": _3, "modelscape": _3, "mwcloudnonprod": _3, "polyspace": _3, "miniserver": _3, "atmeta": _3, "fbsbx": _44, "metaaiusercontent": _6, "meteorapp": _46, "routingthecloud": _3, "same-app": _3, "same-preview": _3, "mydbserver": _3, "mochausercontent": _3, "hostedpi": _3, "mythic-beasts": [0, { "caracal": _3, "customer": _3, "fentiger": _3, "lynx": _3, "ocelot": _3, "oncilla": _3, "onza": _3, "sphinx": _3, "vs": _3, "x": _3, "yali": _3 }], "nospamproxy": [0, { "cloud": [2, { "o365": _3 }] }], "4u": _3, "nfshost": _3, "3utilities": _3, "blogsyte": _3, "ciscofreak": _3, "damnserver": _3, "ddnsking": _3, "ditchyourip": _3, "dnsiskinky": _3, "dynns": _3, "geekgalaxy": _3, "health-carereform": _3, "homesecuritymac": _3, "homesecuritypc": _3, "myactivedirectory": _3, "mysecuritycamera": _3, "myvnc": _3, "net-freaks": _3, "onthewifi": _3, "point2this": _3, "quicksytes": _3, "securitytactics": _3, "servebeer": _3, "servecounterstrike": _3, "serveexchange": _3, "serveftp": _3, "servegame": _3, "servehalflife": _3, "servehttp": _3, "servehumour": _3, "serveirc": _3, "servemp3": _3, "servep2p": _3, "servepics": _3, "servequake": _3, "servesarcasm": _3, "stufftoread": _3, "unusualperson": _3, "workisboring": _3, "myiphost": _3, "observableusercontent": [0, { "static": _3 }], "simplesite": _3, "oaiusercontent": _6, "orsites": _3, "operaunite": _3, "customer-oci": [0, { "*": _3, "oci": _6, "ocp": _6, "ocs": _6 }], "oraclecloudapps": _6, "oraclegovcloudapps": _6, "authgear-staging": _3, "authgearapps": _3, "outsystemscloud": _3, "ownprovider": _3, "pgfog": _3, "gotpantheon": _3, "paywhirl": _6, "forgeblocks": _3, "upsunapp": _3, "postman-echo": _3, "prgmr": [0, { "xen": _3 }], "project-study": [0, { "dev": _3 }], "pythonanywhere": _46, "qa2": _3, "alpha-myqnapcloud": _3, "dev-myqnapcloud": _3, "mycloudnas": _3, "mynascloud": _3, "myqnapcloud": _3, "qualifioapp": _3, "ladesk": _3, "qualyhqpartner": _6, "qualyhqportal": _6, "qbuser": _3, "quipelements": _6, "rackmaze": _3, "readthedocs-hosted": _3, "rhcloud": _3, "onrender": _3, "render": _47, "subsc-pay": _3, "180r": _3, "dojin": _3, "sakuratan": _3, "sakuraweb": _3, "x0": _3, "code": [0, { "builder": _6, "dev-builder": _6, "stg-builder": _6 }], "salesforce": [0, { "platform": [0, { "code-builder-stg": [0, { "test": [0, { "001": _6 }] }] }] }], "logoip": _3, "scrysec": _3, "firewall-gateway": _3, "myshopblocks": _3, "myshopify": _3, "shopitsite": _3, "1kapp": _3, "appchizi": _3, "applinzi": _3, "sinaapp": _3, "vipsinaapp": _3, "streamlitapp": _3, "try-snowplow": _3, "playstation-cloud": _3, "myspreadshop": _3, "w-corp-staticblitz": _3, "w-credentialless-staticblitz": _3, "w-staticblitz": _3, "stackhero-network": _3, "stdlib": [0, { "api": _3 }], "strapiapp": [2, { "media": _3 }], "streak-link": _3, "streaklinks": _3, "streakusercontent": _3, "temp-dns": _3, "dsmynas": _3, "familyds": _3, "mytabit": _3, "taveusercontent": _3, "tb-hosting": _48, "reservd": _3, "thingdustdata": _3, "townnews-staging": _3, "typeform": [0, { "pro": _3 }], "hk": _3, "it": _3, "deus-canvas": _3, "vivenushop": _3, "vultrobjects": _6, "wafflecell": _3, "hotelwithflight": _3, "reserve-online": _3, "cprapid": _3, "pleskns": _3, "remotewd": _3, "wiardweb": [0, { "pages": _3 }], "drive-platform": _3, "base44-sandbox": _3, "wixsite": _3, "wixstudio": _3, "messwithdns": _3, "woltlab-demo": _3, "wpenginepowered": [2, { "js": _3 }], "xnbay": [2, { "u2": _3, "u2-local": _3 }], "xtooldevice": _3, "yolasite": _3 }], "coop": _2, "cr": [1, { "ac": _2, "co": _2, "ed": _2, "fi": _2, "go": _2, "or": _2, "sa": _2 }], "cu": [1, { "com": _2, "edu": _2, "gob": _2, "inf": _2, "nat": _2, "net": _2, "org": _2 }], "cv": [1, { "com": _2, "edu": _2, "id": _2, "int": _2, "net": _2, "nome": _2, "org": _2, "publ": _2 }], "cw": _49, "cx": [1, { "gov": _2, "cloudns": _3, "ath": _3, "info": _3, "assessments": _3, "calculators": _3, "funnels": _3, "paynow": _3, "quizzes": _3, "researched": _3, "tests": _3 }], "cy": [1, { "ac": _2, "biz": _2, "com": [1, { "scaleforce": _50 }], "ekloges": _2, "gov": _2, "ltd": _2, "mil": _2, "net": _2, "org": _2, "press": _2, "pro": _2, "tm": _2 }], "cz": [1, { "gov": _2, "contentproxy9": [0, { "rsc": _3 }], "realm": _3, "e4": _3, "co": _3, "metacentrum": [0, { "cloud": _6, "custom": _3 }], "muni": [0, { "cloud": [0, { "flt": _3, "usr": _3 }] }] }], "de": [1, { "bplaced": _3, "square7": _3, "bwcloud-os-instance": _6, "com": _3, "cosidns": _51, "dnsupdater": _3, "dynamisches-dns": _3, "internet-dns": _3, "l-o-g-i-n": _3, "ddnss": [2, { "dyn": _3, "dyndns": _3 }], "dyn-ip24": _3, "dyndns1": _3, "home-webserver": [2, { "dyn": _3 }], "myhome-server": _3, "dnshome": _3, "fuettertdasnetz": _3, "isteingeek": _3, "istmein": _3, "lebtimnetz": _3, "leitungsen": _3, "traeumtgerade": _3, "frusky": _6, "goip": _3, "xn--gnstigbestellen-zvb": _3, "g\xFCnstigbestellen": _3, "xn--gnstigliefern-wob": _3, "g\xFCnstigliefern": _3, "hs-heilbronn": [0, { "it": [0, { "pages": _3, "pages-research": _3 }] }], "dyn-berlin": _3, "in-berlin": _3, "in-brb": _3, "in-butter": _3, "in-dsl": _3, "in-vpn": _3, "iservschule": _3, "mein-iserv": _3, "schuldock": _3, "schulplattform": _3, "schulserver": _3, "test-iserv": _3, "keymachine": _3, "co": _3, "git-repos": _3, "lcube-server": _3, "svn-repos": _3, "barsy": _3, "webspaceconfig": _3, "123webseite": _3, "rub": _3, "ruhr-uni-bochum": [2, { "noc": [0, { "io": _3 }] }], "logoip": _3, "firewall-gateway": _3, "my-gateway": _3, "my-router": _3, "spdns": _3, "my": _3, "speedpartner": [0, { "customer": _3 }], "myspreadshop": _3, "taifun-dns": _3, "12hp": _3, "2ix": _3, "4lima": _3, "lima-city": _3, "virtual-user": _3, "virtualuser": _3, "community-pro": _3, "diskussionsbereich": _3, "xenonconnect": _6 }], "dj": _2, "dk": [1, { "biz": _3, "co": _3, "firm": _3, "reg": _3, "store": _3, "123hjemmeside": _3, "myspreadshop": _3 }], "dm": _53, "do": [1, { "art": _2, "com": _2, "edu": _2, "gob": _2, "gov": _2, "mil": _2, "net": _2, "org": _2, "sld": _2, "web": _2 }], "dz": [1, { "art": _2, "asso": _2, "com": _2, "edu": _2, "gov": _2, "net": _2, "org": _2, "pol": _2, "soc": _2, "tm": _2 }], "ec": [1, { "abg": _2, "adm": _2, "agron": _2, "arqt": _2, "art": _2, "bar": _2, "chef": _2, "com": _2, "cont": _2, "cpa": _2, "cue": _2, "dent": _2, "dgn": _2, "disco": _2, "doc": _2, "edu": _2, "eng": _2, "esm": _2, "fin": _2, "fot": _2, "gal": _2, "gob": _2, "gov": _2, "gye": _2, "ibr": _2, "info": _2, "k12": _2, "lat": _2, "loj": _2, "med": _2, "mil": _2, "mktg": _2, "mon": _2, "net": _2, "ntr": _2, "odont": _2, "org": _2, "pro": _2, "prof": _2, "psic": _2, "psiq": _2, "pub": _2, "rio": _2, "rrpp": _2, "sal": _2, "tech": _2, "tul": _2, "tur": _2, "uio": _2, "vet": _2, "xxx": _2, "base": _3, "official": _3 }], "edu": [1, { "rit": [0, { "git-pages": _3 }] }], "ee": [1, { "aip": _2, "com": _2, "edu": _2, "fie": _2, "gov": _2, "lib": _2, "med": _2, "org": _2, "pri": _2, "riik": _2 }], "eg": [1, { "ac": _2, "com": _2, "edu": _2, "eun": _2, "gov": _2, "info": _2, "me": _2, "mil": _2, "name": _2, "net": _2, "org": _2, "sci": _2, "sport": _2, "tv": _2 }], "er": _21, "es": [1, { "com": _2, "edu": _2, "gob": _2, "nom": _2, "org": _2, "123miweb": _3, "myspreadshop": _3 }], "et": [1, { "biz": _2, "com": _2, "edu": _2, "gov": _2, "info": _2, "name": _2, "net": _2, "org": _2 }], "eu": [1, { "amazonwebservices": [0, { "on": [0, { "eusc-de-east-1": [0, { "cognito-idp": _41 }] }] }], "cloudns": _3, "prvw": _3, "deuxfleurs": _3, "dogado": [0, { "jelastic": _3 }], "barsy": _3, "spdns": _3, "nxa": _6, "directwp": _3, "transurl": _6 }], "fi": [1, { "aland": _2, "dy": _3, "xn--hkkinen-5wa": _3, "h\xE4kkinen": _3, "iki": _3, "cloudplatform": [0, { "fi": _3 }], "datacenter": [0, { "demo": _3, "paas": _3 }], "kapsi": _3, "123kotisivu": _3, "myspreadshop": _3 }], "fj": [1, { "ac": _2, "biz": _2, "com": _2, "edu": _2, "gov": _2, "id": _2, "info": _2, "mil": _2, "name": _2, "net": _2, "org": _2, "pro": _2 }], "fk": _21, "fm": [1, { "com": _2, "edu": _2, "net": _2, "org": _2, "radio": _3, "user": _6 }], "fo": _2, "fr": [1, { "asso": _2, "com": _2, "gouv": _2, "nom": _2, "prd": _2, "tm": _2, "avoues": _2, "cci": _2, "greta": _2, "huissier-justice": _2, "fbx-os": _3, "fbxos": _3, "freebox-os": _3, "freeboxos": _3, "goupile": _3, "kdns": _3, "123siteweb": _3, "on-web": _3, "chirurgiens-dentistes-en-france": _3, "dedibox": _3, "aeroport": _3, "avocat": _3, "chambagri": _3, "chirurgiens-dentistes": _3, "experts-comptables": _3, "medecin": _3, "notaires": _3, "pharmacien": _3, "port": _3, "veterinaire": _3, "myspreadshop": _3, "ynh": _3 }], "ga": _2, "gb": _2, "gd": [1, { "edu": _2, "gov": _2 }], "ge": [1, { "com": _2, "edu": _2, "gov": _2, "net": _2, "org": _2, "pvt": _2, "school": _2 }], "gf": _2, "gg": [1, { "co": _2, "net": _2, "org": _2, "ply": [0, { "at": _6, "d6": _3 }], "botdash": _3, "kaas": _3, "stackit": _3, "panel": [2, { "daemon": _3 }] }], "gh": [1, { "biz": _2, "com": _2, "edu": _2, "gov": _2, "mil": _2, "net": _2, "org": _2 }], "gi": [1, { "com": _2, "edu": _2, "gov": _2, "ltd": _2, "mod": _2, "org": _2 }], "gl": [1, { "co": _2, "com": _2, "edu": _2, "net": _2, "org": _2 }], "gm": _2, "gn": [1, { "ac": _2, "com": _2, "edu": _2, "gov": _2, "net": _2, "org": _2 }], "gov": _2, "gp": [1, { "asso": _2, "com": _2, "edu": _2, "mobi": _2, "net": _2, "org": _2 }], "gq": _2, "gr": [1, { "com": _2, "edu": _2, "gov": _2, "net": _2, "org": _2, "barsy": _3, "simplesite": _3 }], "gs": _2, "gt": [1, { "com": _2, "edu": _2, "gob": _2, "ind": _2, "mil": _2, "net": _2, "org": _2 }], "gu": [1, { "com": _2, "edu": _2, "gov": _2, "guam": _2, "info": _2, "net": _2, "org": _2, "web": _2 }], "gw": [1, { "nx": _3 }], "gy": _53, "hk": [1, { "com": _2, "edu": _2, "gov": _2, "idv": _2, "net": _2, "org": _2, "xn--ciqpn": _2, "\u4E2A\u4EBA": _2, "xn--gmqw5a": _2, "\u500B\u4EBA": _2, "xn--55qx5d": _2, "\u516C\u53F8": _2, "xn--mxtq1m": _2, "\u653F\u5E9C": _2, "xn--lcvr32d": _2, "\u654E\u80B2": _2, "xn--wcvs22d": _2, "\u6559\u80B2": _2, "xn--gmq050i": _2, "\u7B87\u4EBA": _2, "xn--uc0atv": _2, "\u7D44\u7E54": _2, "xn--uc0ay4a": _2, "\u7D44\u7EC7": _2, "xn--od0alg": _2, "\u7DB2\u7D61": _2, "xn--zf0avx": _2, "\u7DB2\u7EDC": _2, "xn--mk0axi": _2, "\u7EC4\u7E54": _2, "xn--tn0ag": _2, "\u7EC4\u7EC7": _2, "xn--od0aq3b": _2, "\u7F51\u7D61": _2, "xn--io0a7i": _2, "\u7F51\u7EDC": _2, "inc": _3, "ltd": _3 }], "hm": _2, "hn": [1, { "com": _2, "edu": _2, "gob": _2, "mil": _2, "net": _2, "org": _2 }], "hr": [1, { "com": _2, "from": _2, "iz": _2, "name": _2, "brendly": _20 }], "ht": [1, { "adult": _2, "art": _2, "asso": _2, "com": _2, "coop": _2, "edu": _2, "firm": _2, "gouv": _2, "info": _2, "med": _2, "net": _2, "org": _2, "perso": _2, "pol": _2, "pro": _2, "rel": _2, "shop": _2, "rt": _3 }], "hu": [1, { "2000": _2, "agrar": _2, "bolt": _2, "casino": _2, "city": _2, "co": _2, "erotica": _2, "erotika": _2, "film": _2, "forum": _2, "games": _2, "hotel": _2, "info": _2, "ingatlan": _2, "jogasz": _2, "konyvelo": _2, "lakas": _2, "media": _2, "news": _2, "org": _2, "priv": _2, "reklam": _2, "sex": _2, "shop": _2, "sport": _2, "suli": _2, "szex": _2, "tm": _2, "tozsde": _2, "utazas": _2, "video": _2 }], "id": [1, { "ac": _2, "biz": _2, "co": _2, "desa": _2, "go": _2, "kop": _2, "mil": _2, "my": _2, "net": _2, "or": _2, "ponpes": _2, "sch": _2, "web": _2, "xn--9tfky": _2, "\u1B29\u1B2E\u1B36": _2, "e": _3, "zone": _3 }], "ie": [1, { "gov": _2, "myspreadshop": _3 }], "il": [1, { "ac": _2, "co": [1, { "ravpage": _3, "mytabit": _3, "tabitorder": _3 }], "gov": _2, "idf": _2, "k12": _2, "muni": _2, "net": _2, "org": _2 }], "xn--4dbrk0ce": [1, { "xn--4dbgdty6c": _2, "xn--5dbhl8d": _2, "xn--8dbq2a": _2, "xn--hebda8b": _2 }], "\u05D9\u05E9\u05E8\u05D0\u05DC": [1, { "\u05D0\u05E7\u05D3\u05DE\u05D9\u05D4": _2, "\u05D9\u05E9\u05D5\u05D1": _2, "\u05E6\u05D4\u05DC": _2, "\u05DE\u05DE\u05E9\u05DC": _2 }], "im": [1, { "ac": _2, "co": [1, { "ltd": _2, "plc": _2 }], "com": _2, "net": _2, "org": _2, "tt": _2, "tv": _2 }], "in": [1, { "5g": _2, "6g": _2, "ac": _2, "ai": _2, "am": _2, "bank": _2, "bihar": _2, "biz": _2, "business": _2, "ca": _2, "cn": _2, "co": _2, "com": _2, "coop": _2, "cs": _2, "delhi": _2, "dr": _2, "edu": _2, "er": _2, "fin": _2, "firm": _2, "gen": _2, "gov": _2, "gujarat": _2, "ind": _2, "info": _2, "int": _2, "internet": _2, "io": _2, "me": _2, "mil": _2, "net": _2, "nic": _2, "org": _2, "pg": _2, "post": _2, "pro": _2, "res": _2, "travel": _2, "tv": _2, "uk": _2, "up": _2, "us": _2, "cloudns": _3, "barsy": _3, "web": _3, "indevs": _3, "supabase": _3 }], "info": [1, { "cloudns": _3, "dynamic-dns": _3, "barrel-of-knowledge": _3, "barrell-of-knowledge": _3, "dyndns": _3, "for-our": _3, "groks-the": _3, "groks-this": _3, "here-for-more": _3, "knowsitall": _3, "selfip": _3, "webhop": _3, "barsy": _3, "mayfirst": _3, "mittwald": _3, "mittwaldserver": _3, "typo3server": _3, "dvrcam": _3, "ilovecollege": _3, "no-ip": _3, "forumz": _3, "nsupdate": _3, "dnsupdate": _3, "v-info": _3 }], "int": [1, { "eu": _2 }], "io": [1, { "2038": _3, "co": _2, "com": _2, "edu": _2, "gov": _2, "mil": _2, "net": _2, "nom": _2, "org": _2, "on-acorn": _6, "myaddr": _3, "apigee": _3, "b-data": _3, "beagleboard": _3, "bitbucket": _3, "bluebite": _3, "boxfuse": _3, "brave": _7, "browsersafetymark": _3, "bubble": _56, "bubbleapps": _3, "bigv": [0, { "uk0": _3 }], "cleverapps": _3, "cloudbeesusercontent": _3, "dappnode": [0, { "dyndns": _3 }], "darklang": _3, "definima": _3, "dedyn": _3, "icp0": _57, "icp1": _57, "qzz": _3, "fh-muenster": _3, "gitbook": _3, "github": _3, "gitlab": _3, "lolipop": _3, "hasura-app": _3, "hostyhosting": _3, "hypernode": _3, "moonscale": _6, "beebyte": _45, "beebyteapp": [0, { "sekd1": _3 }], "jele": _3, "keenetic": _3, "kiloapps": _3, "webthings": _3, "loginline": _3, "barsy": _3, "azurecontainer": _6, "ngrok": [2, { "ap": _3, "au": _3, "eu": _3, "in": _3, "jp": _3, "sa": _3, "us": _3 }], "nodeart": [0, { "stage": _3 }], "pantheonsite": _3, "forgerock": [0, { "id": _3 }], "pstmn": [2, { "mock": _3 }], "protonet": _3, "qcx": [2, { "sys": _6 }], "qoto": _3, "vaporcloud": _3, "myrdbx": _3, "rb-hosting": _48, "on-k3s": _6, "on-rio": _6, "readthedocs": _3, "resindevice": _3, "resinstaging": [0, { "devices": _3 }], "hzc": _3, "sandcats": _3, "scrypted": [0, { "client": _3 }], "mo-siemens": _3, "lair": _44, "stolos": _6, "musician": _3, "utwente": _3, "edugit": _3, "telebit": _3, "thingdust": [0, { "dev": _58, "disrec": _58, "prod": _59, "testing": _58 }], "tickets": _3, "webflow": _3, "webflowtest": _3, "drive-platform": _3, "editorx": _3, "wixstudio": _3, "basicserver": _3, "virtualserver": _3 }], "iq": _5, "ir": [1, { "ac": _2, "co": _2, "gov": _2, "id": _2, "net": _2, "org": _2, "sch": _2, "xn--mgba3a4f16a": _2, "\u0627\u06CC\u0631\u0627\u0646": _2, "xn--mgba3a4fra": _2, "\u0627\u064A\u0631\u0627\u0646": _2, "arvanedge": _3, "vistablog": _3 }], "is": _2, "it": [1, { "edu": _2, "gov": _2, "abr": _2, "abruzzo": _2, "aosta-valley": _2, "aostavalley": _2, "bas": _2, "basilicata": _2, "cal": _2, "calabria": _2, "cam": _2, "campania": _2, "emilia-romagna": _2, "emiliaromagna": _2, "emr": _2, "friuli-v-giulia": _2, "friuli-ve-giulia": _2, "friuli-vegiulia": _2, "friuli-venezia-giulia": _2, "friuli-veneziagiulia": _2, "friuli-vgiulia": _2, "friuliv-giulia": _2, "friulive-giulia": _2, "friulivegiulia": _2, "friulivenezia-giulia": _2, "friuliveneziagiulia": _2, "friulivgiulia": _2, "fvg": _2, "laz": _2, "lazio": _2, "lig": _2, "liguria": _2, "lom": _2, "lombardia": _2, "lombardy": _2, "lucania": _2, "mar": _2, "marche": _2, "mol": _2, "molise": _2, "piedmont": _2, "piemonte": _2, "pmn": _2, "pug": _2, "puglia": _2, "sar": _2, "sardegna": _2, "sardinia": _2, "sic": _2, "sicilia": _2, "sicily": _2, "taa": _2, "tos": _2, "toscana": _2, "trentin-sud-tirol": _2, "xn--trentin-sd-tirol-rzb": _2, "trentin-s\xFCd-tirol": _2, "trentin-sudtirol": _2, "xn--trentin-sdtirol-7vb": _2, "trentin-s\xFCdtirol": _2, "trentin-sued-tirol": _2, "trentin-suedtirol": _2, "trentino": _2, "trentino-a-adige": _2, "trentino-aadige": _2, "trentino-alto-adige": _2, "trentino-altoadige": _2, "trentino-s-tirol": _2, "trentino-stirol": _2, "trentino-sud-tirol": _2, "xn--trentino-sd-tirol-c3b": _2, "trentino-s\xFCd-tirol": _2, "trentino-sudtirol": _2, "xn--trentino-sdtirol-szb": _2, "trentino-s\xFCdtirol": _2, "trentino-sued-tirol": _2, "trentino-suedtirol": _2, "trentinoa-adige": _2, "trentinoaadige": _2, "trentinoalto-adige": _2, "trentinoaltoadige": _2, "trentinos-tirol": _2, "trentinostirol": _2, "trentinosud-tirol": _2, "xn--trentinosd-tirol-rzb": _2, "trentinos\xFCd-tirol": _2, "trentinosudtirol": _2, "xn--trentinosdtirol-7vb": _2, "trentinos\xFCdtirol": _2, "trentinosued-tirol": _2, "trentinosuedtirol": _2, "trentinsud-tirol": _2, "xn--trentinsd-tirol-6vb": _2, "trentins\xFCd-tirol": _2, "trentinsudtirol": _2, "xn--trentinsdtirol-nsb": _2, "trentins\xFCdtirol": _2, "trentinsued-tirol": _2, "trentinsuedtirol": _2, "tuscany": _2, "umb": _2, "umbria": _2, "val-d-aosta": _2, "val-daosta": _2, "vald-aosta": _2, "valdaosta": _2, "valle-aosta": _2, "valle-d-aosta": _2, "valle-daosta": _2, "valleaosta": _2, "valled-aosta": _2, "valledaosta": _2, "vallee-aoste": _2, "xn--valle-aoste-ebb": _2, "vall\xE9e-aoste": _2, "vallee-d-aoste": _2, "xn--valle-d-aoste-ehb": _2, "vall\xE9e-d-aoste": _2, "valleeaoste": _2, "xn--valleaoste-e7a": _2, "vall\xE9eaoste": _2, "valleedaoste": _2, "xn--valledaoste-ebb": _2, "vall\xE9edaoste": _2, "vao": _2, "vda": _2, "ven": _2, "veneto": _2, "ag": _2, "agrigento": _2, "al": _2, "alessandria": _2, "alto-adige": _2, "altoadige": _2, "an": _2, "ancona": _2, "andria-barletta-trani": _2, "andria-trani-barletta": _2, "andriabarlettatrani": _2, "andriatranibarletta": _2, "ao": _2, "aosta": _2, "aoste": _2, "ap": _2, "aq": _2, "aquila": _2, "ar": _2, "arezzo": _2, "ascoli-piceno": _2, "ascolipiceno": _2, "asti": _2, "at": _2, "av": _2, "avellino": _2, "ba": _2, "balsan": _2, "balsan-sudtirol": _2, "xn--balsan-sdtirol-nsb": _2, "balsan-s\xFCdtirol": _2, "balsan-suedtirol": _2, "bari": _2, "barletta-trani-andria": _2, "barlettatraniandria": _2, "belluno": _2, "benevento": _2, "bergamo": _2, "bg": _2, "bi": _2, "biella": _2, "bl": _2, "bn": _2, "bo": _2, "bologna": _2, "bolzano": _2, "bolzano-altoadige": _2, "bozen": _2, "bozen-sudtirol": _2, "xn--bozen-sdtirol-2ob": _2, "bozen-s\xFCdtirol": _2, "bozen-suedtirol": _2, "br": _2, "brescia": _2, "brindisi": _2, "bs": _2, "bt": _2, "bulsan": _2, "bulsan-sudtirol": _2, "xn--bulsan-sdtirol-nsb": _2, "bulsan-s\xFCdtirol": _2, "bulsan-suedtirol": _2, "bz": _2, "ca": _2, "cagliari": _2, "caltanissetta": _2, "campidano-medio": _2, "campidanomedio": _2, "campobasso": _2, "carbonia-iglesias": _2, "carboniaiglesias": _2, "carrara-massa": _2, "carraramassa": _2, "caserta": _2, "catania": _2, "catanzaro": _2, "cb": _2, "ce": _2, "cesena-forli": _2, "xn--cesena-forl-mcb": _2, "cesena-forl\xEC": _2, "cesenaforli": _2, "xn--cesenaforl-i8a": _2, "cesenaforl\xEC": _2, "ch": _2, "chieti": _2, "ci": _2, "cl": _2, "cn": _2, "co": _2, "como": _2, "cosenza": _2, "cr": _2, "cremona": _2, "crotone": _2, "cs": _2, "ct": _2, "cuneo": _2, "cz": _2, "dell-ogliastra": _2, "dellogliastra": _2, "en": _2, "enna": _2, "fc": _2, "fe": _2, "fermo": _2, "ferrara": _2, "fg": _2, "fi": _2, "firenze": _2, "florence": _2, "fm": _2, "foggia": _2, "forli-cesena": _2, "xn--forl-cesena-fcb": _2, "forl\xEC-cesena": _2, "forlicesena": _2, "xn--forlcesena-c8a": _2, "forl\xECcesena": _2, "fr": _2, "frosinone": _2, "ge": _2, "genoa": _2, "genova": _2, "go": _2, "gorizia": _2, "gr": _2, "grosseto": _2, "iglesias-carbonia": _2, "iglesiascarbonia": _2, "im": _2, "imperia": _2, "is": _2, "isernia": _2, "kr": _2, "la-spezia": _2, "laquila": _2, "laspezia": _2, "latina": _2, "lc": _2, "le": _2, "lecce": _2, "lecco": _2, "li": _2, "livorno": _2, "lo": _2, "lodi": _2, "lt": _2, "lu": _2, "lucca": _2, "macerata": _2, "mantova": _2, "massa-carrara": _2, "massacarrara": _2, "matera": _2, "mb": _2, "mc": _2, "me": _2, "medio-campidano": _2, "mediocampidano": _2, "messina": _2, "mi": _2, "milan": _2, "milano": _2, "mn": _2, "mo": _2, "modena": _2, "monza": _2, "monza-brianza": _2, "monza-e-della-brianza": _2, "monzabrianza": _2, "monzaebrianza": _2, "monzaedellabrianza": _2, "ms": _2, "mt": _2, "na": _2, "naples": _2, "napoli": _2, "no": _2, "novara": _2, "nu": _2, "nuoro": _2, "og": _2, "ogliastra": _2, "olbia-tempio": _2, "olbiatempio": _2, "or": _2, "oristano": _2, "ot": _2, "pa": _2, "padova": _2, "padua": _2, "palermo": _2, "parma": _2, "pavia": _2, "pc": _2, "pd": _2, "pe": _2, "perugia": _2, "pesaro-urbino": _2, "pesarourbino": _2, "pescara": _2, "pg": _2, "pi": _2, "piacenza": _2, "pisa": _2, "pistoia": _2, "pn": _2, "po": _2, "pordenone": _2, "potenza": _2, "pr": _2, "prato": _2, "pt": _2, "pu": _2, "pv": _2, "pz": _2, "ra": _2, "ragusa": _2, "ravenna": _2, "rc": _2, "re": _2, "reggio-calabria": _2, "reggio-emilia": _2, "reggiocalabria": _2, "reggioemilia": _2, "rg": _2, "ri": _2, "rieti": _2, "rimini": _2, "rm": _2, "rn": _2, "ro": _2, "roma": _2, "rome": _2, "rovigo": _2, "sa": _2, "salerno": _2, "sassari": _2, "savona": _2, "si": _2, "siena": _2, "siracusa": _2, "so": _2, "sondrio": _2, "sp": _2, "sr": _2, "ss": _2, "xn--sdtirol-n2a": _2, "s\xFCdtirol": _2, "suedtirol": _2, "sv": _2, "ta": _2, "taranto": _2, "te": _2, "tempio-olbia": _2, "tempioolbia": _2, "teramo": _2, "terni": _2, "tn": _2, "to": _2, "torino": _2, "tp": _2, "tr": _2, "trani-andria-barletta": _2, "trani-barletta-andria": _2, "traniandriabarletta": _2, "tranibarlettaandria": _2, "trapani": _2, "trento": _2, "treviso": _2, "trieste": _2, "ts": _2, "turin": _2, "tv": _2, "ud": _2, "udine": _2, "urbino-pesaro": _2, "urbinopesaro": _2, "va": _2, "varese": _2, "vb": _2, "vc": _2, "ve": _2, "venezia": _2, "venice": _2, "verbania": _2, "vercelli": _2, "verona": _2, "vi": _2, "vibo-valentia": _2, "vibovalentia": _2, "vicenza": _2, "viterbo": _2, "vr": _2, "vs": _2, "vt": _2, "vv": _2, "ibxos": _3, "iliadboxos": _3, "neen": [0, { "jc": _3 }], "123homepage": _3, "16-b": _3, "32-b": _3, "64-b": _3, "myspreadshop": _3, "syncloud": _3 }], "je": [1, { "co": _2, "net": _2, "org": _2, "of": _3 }], "jm": _21, "jo": [1, { "agri": _2, "ai": _2, "com": _2, "edu": _2, "eng": _2, "fm": _2, "gov": _2, "mil": _2, "net": _2, "org": _2, "per": _2, "phd": _2, "sch": _2, "tv": _2 }], "jobs": _2, "jp": [1, { "ac": _2, "ad": _2, "co": _2, "ed": _2, "go": _2, "gr": _2, "lg": _2, "ne": [1, { "aseinet": _55, "gehirn": _3, "ivory": _3, "mail-box": _3, "mints": _3, "mokuren": _3, "opal": _3, "sakura": _3, "sumomo": _3, "topaz": _3 }], "or": _2, "aichi": [1, { "aisai": _2, "ama": _2, "anjo": _2, "asuke": _2, "chiryu": _2, "chita": _2, "fuso": _2, "gamagori": _2, "handa": _2, "hazu": _2, "hekinan": _2, "higashiura": _2, "ichinomiya": _2, "inazawa": _2, "inuyama": _2, "isshiki": _2, "iwakura": _2, "kanie": _2, "kariya": _2, "kasugai": _2, "kira": _2, "kiyosu": _2, "komaki": _2, "konan": _2, "kota": _2, "mihama": _2, "miyoshi": _2, "nishio": _2, "nisshin": _2, "obu": _2, "oguchi": _2, "oharu": _2, "okazaki": _2, "owariasahi": _2, "seto": _2, "shikatsu": _2, "shinshiro": _2, "shitara": _2, "tahara": _2, "takahama": _2, "tobishima": _2, "toei": _2, "togo": _2, "tokai": _2, "tokoname": _2, "toyoake": _2, "toyohashi": _2, "toyokawa": _2, "toyone": _2, "toyota": _2, "tsushima": _2, "yatomi": _2 }], "akita": [1, { "akita": _2, "daisen": _2, "fujisato": _2, "gojome": _2, "hachirogata": _2, "happou": _2, "higashinaruse": _2, "honjo": _2, "honjyo": _2, "ikawa": _2, "kamikoani": _2, "kamioka": _2, "katagami": _2, "kazuno": _2, "kitaakita": _2, "kosaka": _2, "kyowa": _2, "misato": _2, "mitane": _2, "moriyoshi": _2, "nikaho": _2, "noshiro": _2, "odate": _2, "oga": _2, "ogata": _2, "semboku": _2, "yokote": _2, "yurihonjo": _2 }], "aomori": [1, { "aomori": _2, "gonohe": _2, "hachinohe": _2, "hashikami": _2, "hiranai": _2, "hirosaki": _2, "itayanagi": _2, "kuroishi": _2, "misawa": _2, "mutsu": _2, "nakadomari": _2, "noheji": _2, "oirase": _2, "owani": _2, "rokunohe": _2, "sannohe": _2, "shichinohe": _2, "shingo": _2, "takko": _2, "towada": _2, "tsugaru": _2, "tsuruta": _2 }], "chiba": [1, { "abiko": _2, "asahi": _2, "chonan": _2, "chosei": _2, "choshi": _2, "chuo": _2, "funabashi": _2, "futtsu": _2, "hanamigawa": _2, "ichihara": _2, "ichikawa": _2, "ichinomiya": _2, "inzai": _2, "isumi": _2, "kamagaya": _2, "kamogawa": _2, "kashiwa": _2, "katori": _2, "katsuura": _2, "kimitsu": _2, "kisarazu": _2, "kozaki": _2, "kujukuri": _2, "kyonan": _2, "matsudo": _2, "midori": _2, "mihama": _2, "minamiboso": _2, "mobara": _2, "mutsuzawa": _2, "nagara": _2, "nagareyama": _2, "narashino": _2, "narita": _2, "noda": _2, "oamishirasato": _2, "omigawa": _2, "onjuku": _2, "otaki": _2, "sakae": _2, "sakura": _2, "shimofusa": _2, "shirako": _2, "shiroi": _2, "shisui": _2, "sodegaura": _2, "sosa": _2, "tako": _2, "tateyama": _2, "togane": _2, "tohnosho": _2, "tomisato": _2, "urayasu": _2, "yachimata": _2, "yachiyo": _2, "yokaichiba": _2, "yokoshibahikari": _2, "yotsukaido": _2 }], "ehime": [1, { "ainan": _2, "honai": _2, "ikata": _2, "imabari": _2, "iyo": _2, "kamijima": _2, "kihoku": _2, "kumakogen": _2, "masaki": _2, "matsuno": _2, "matsuyama": _2, "namikata": _2, "niihama": _2, "ozu": _2, "saijo": _2, "seiyo": _2, "shikokuchuo": _2, "tobe": _2, "toon": _2, "uchiko": _2, "uwajima": _2, "yawatahama": _2 }], "fukui": [1, { "echizen": _2, "eiheiji": _2, "fukui": _2, "ikeda": _2, "katsuyama": _2, "mihama": _2, "minamiechizen": _2, "obama": _2, "ohi": _2, "ono": _2, "sabae": _2, "sakai": _2, "takahama": _2, "tsuruga": _2, "wakasa": _2 }], "fukuoka": [1, { "ashiya": _2, "buzen": _2, "chikugo": _2, "chikuho": _2, "chikujo": _2, "chikushino": _2, "chikuzen": _2, "chuo": _2, "dazaifu": _2, "fukuchi": _2, "hakata": _2, "higashi": _2, "hirokawa": _2, "hisayama": _2, "iizuka": _2, "inatsuki": _2, "kaho": _2, "kasuga": _2, "kasuya": _2, "kawara": _2, "keisen": _2, "koga": _2, "kurate": _2, "kurogi": _2, "kurume": _2, "minami": _2, "miyako": _2, "miyama": _2, "miyawaka": _2, "mizumaki": _2, "munakata": _2, "nakagawa": _2, "nakama": _2, "nishi": _2, "nogata": _2, "ogori": _2, "okagaki": _2, "okawa": _2, "oki": _2, "omuta": _2, "onga": _2, "onojo": _2, "oto": _2, "saigawa": _2, "sasaguri": _2, "shingu": _2, "shinyoshitomi": _2, "shonai": _2, "soeda": _2, "sue": _2, "tachiarai": _2, "tagawa": _2, "takata": _2, "toho": _2, "toyotsu": _2, "tsuiki": _2, "ukiha": _2, "umi": _2, "usui": _2, "yamada": _2, "yame": _2, "yanagawa": _2, "yukuhashi": _2 }], "fukushima": [1, { "aizubange": _2, "aizumisato": _2, "aizuwakamatsu": _2, "asakawa": _2, "bandai": _2, "date": _2, "fukushima": _2, "furudono": _2, "futaba": _2, "hanawa": _2, "higashi": _2, "hirata": _2, "hirono": _2, "iitate": _2, "inawashiro": _2, "ishikawa": _2, "iwaki": _2, "izumizaki": _2, "kagamiishi": _2, "kaneyama": _2, "kawamata": _2, "kitakata": _2, "kitashiobara": _2, "koori": _2, "koriyama": _2, "kunimi": _2, "miharu": _2, "mishima": _2, "namie": _2, "nango": _2, "nishiaizu": _2, "nishigo": _2, "okuma": _2, "omotego": _2, "ono": _2, "otama": _2, "samegawa": _2, "shimogo": _2, "shirakawa": _2, "showa": _2, "soma": _2, "sukagawa": _2, "taishin": _2, "tamakawa": _2, "tanagura": _2, "tenei": _2, "yabuki": _2, "yamato": _2, "yamatsuri": _2, "yanaizu": _2, "yugawa": _2 }], "gifu": [1, { "anpachi": _2, "ena": _2, "gifu": _2, "ginan": _2, "godo": _2, "gujo": _2, "hashima": _2, "hichiso": _2, "hida": _2, "higashishirakawa": _2, "ibigawa": _2, "ikeda": _2, "kakamigahara": _2, "kani": _2, "kasahara": _2, "kasamatsu": _2, "kawaue": _2, "kitagata": _2, "mino": _2, "minokamo": _2, "mitake": _2, "mizunami": _2, "motosu": _2, "nakatsugawa": _2, "ogaki": _2, "sakahogi": _2, "seki": _2, "sekigahara": _2, "shirakawa": _2, "tajimi": _2, "takayama": _2, "tarui": _2, "toki": _2, "tomika": _2, "wanouchi": _2, "yamagata": _2, "yaotsu": _2, "yoro": _2 }], "gunma": [1, { "annaka": _2, "chiyoda": _2, "fujioka": _2, "higashiagatsuma": _2, "isesaki": _2, "itakura": _2, "kanna": _2, "kanra": _2, "katashina": _2, "kawaba": _2, "kiryu": _2, "kusatsu": _2, "maebashi": _2, "meiwa": _2, "midori": _2, "minakami": _2, "naganohara": _2, "nakanojo": _2, "nanmoku": _2, "numata": _2, "oizumi": _2, "ora": _2, "ota": _2, "shibukawa": _2, "shimonita": _2, "shinto": _2, "showa": _2, "takasaki": _2, "takayama": _2, "tamamura": _2, "tatebayashi": _2, "tomioka": _2, "tsukiyono": _2, "tsumagoi": _2, "ueno": _2, "yoshioka": _2 }], "hiroshima": [1, { "asaminami": _2, "daiwa": _2, "etajima": _2, "fuchu": _2, "fukuyama": _2, "hatsukaichi": _2, "higashihiroshima": _2, "hongo": _2, "jinsekikogen": _2, "kaita": _2, "kui": _2, "kumano": _2, "kure": _2, "mihara": _2, "miyoshi": _2, "naka": _2, "onomichi": _2, "osakikamijima": _2, "otake": _2, "saka": _2, "sera": _2, "seranishi": _2, "shinichi": _2, "shobara": _2, "takehara": _2 }], "hokkaido": [1, { "abashiri": _2, "abira": _2, "aibetsu": _2, "akabira": _2, "akkeshi": _2, "asahikawa": _2, "ashibetsu": _2, "ashoro": _2, "assabu": _2, "atsuma": _2, "bibai": _2, "biei": _2, "bifuka": _2, "bihoro": _2, "biratori": _2, "chippubetsu": _2, "chitose": _2, "date": _2, "ebetsu": _2, "embetsu": _2, "eniwa": _2, "erimo": _2, "esan": _2, "esashi": _2, "fukagawa": _2, "fukushima": _2, "furano": _2, "furubira": _2, "haboro": _2, "hakodate": _2, "hamatonbetsu": _2, "hidaka": _2, "higashikagura": _2, "higashikawa": _2, "hiroo": _2, "hokuryu": _2, "hokuto": _2, "honbetsu": _2, "horokanai": _2, "horonobe": _2, "ikeda": _2, "imakane": _2, "ishikari": _2, "iwamizawa": _2, "iwanai": _2, "kamifurano": _2, "kamikawa": _2, "kamishihoro": _2, "kamisunagawa": _2, "kamoenai": _2, "kayabe": _2, "kembuchi": _2, "kikonai": _2, "kimobetsu": _2, "kitahiroshima": _2, "kitami": _2, "kiyosato": _2, "koshimizu": _2, "kunneppu": _2, "kuriyama": _2, "kuromatsunai": _2, "kushiro": _2, "kutchan": _2, "kyowa": _2, "mashike": _2, "matsumae": _2, "mikasa": _2, "minamifurano": _2, "mombetsu": _2, "moseushi": _2, "mukawa": _2, "muroran": _2, "naie": _2, "nakagawa": _2, "nakasatsunai": _2, "nakatombetsu": _2, "nanae": _2, "nanporo": _2, "nayoro": _2, "nemuro": _2, "niikappu": _2, "niki": _2, "nishiokoppe": _2, "noboribetsu": _2, "numata": _2, "obihiro": _2, "obira": _2, "oketo": _2, "okoppe": _2, "otaru": _2, "otobe": _2, "otofuke": _2, "otoineppu": _2, "oumu": _2, "ozora": _2, "pippu": _2, "rankoshi": _2, "rebun": _2, "rikubetsu": _2, "rishiri": _2, "rishirifuji": _2, "saroma": _2, "sarufutsu": _2, "shakotan": _2, "shari": _2, "shibecha": _2, "shibetsu": _2, "shikabe": _2, "shikaoi": _2, "shimamaki": _2, "shimizu": _2, "shimokawa": _2, "shinshinotsu": _2, "shintoku": _2, "shiranuka": _2, "shiraoi": _2, "shiriuchi": _2, "sobetsu": _2, "sunagawa": _2, "taiki": _2, "takasu": _2, "takikawa": _2, "takinoue": _2, "teshikaga": _2, "tobetsu": _2, "tohma": _2, "tomakomai": _2, "tomari": _2, "toya": _2, "toyako": _2, "toyotomi": _2, "toyoura": _2, "tsubetsu": _2, "tsukigata": _2, "urakawa": _2, "urausu": _2, "uryu": _2, "utashinai": _2, "wakkanai": _2, "wassamu": _2, "yakumo": _2, "yoichi": _2 }], "hyogo": [1, { "aioi": _2, "akashi": _2, "ako": _2, "amagasaki": _2, "aogaki": _2, "asago": _2, "ashiya": _2, "awaji": _2, "fukusaki": _2, "goshiki": _2, "harima": _2, "himeji": _2, "ichikawa": _2, "inagawa": _2, "itami": _2, "kakogawa": _2, "kamigori": _2, "kamikawa": _2, "kasai": _2, "kasuga": _2, "kawanishi": _2, "miki": _2, "minamiawaji": _2, "nishinomiya": _2, "nishiwaki": _2, "ono": _2, "sanda": _2, "sannan": _2, "sasayama": _2, "sayo": _2, "shingu": _2, "shinonsen": _2, "shiso": _2, "sumoto": _2, "taishi": _2, "taka": _2, "takarazuka": _2, "takasago": _2, "takino": _2, "tamba": _2, "tatsuno": _2, "toyooka": _2, "yabu": _2, "yashiro": _2, "yoka": _2, "yokawa": _2 }], "ibaraki": [1, { "ami": _2, "asahi": _2, "bando": _2, "chikusei": _2, "daigo": _2, "fujishiro": _2, "hitachi": _2, "hitachinaka": _2, "hitachiomiya": _2, "hitachiota": _2, "ibaraki": _2, "ina": _2, "inashiki": _2, "itako": _2, "iwama": _2, "joso": _2, "kamisu": _2, "kasama": _2, "kashima": _2, "kasumigaura": _2, "koga": _2, "miho": _2, "mito": _2, "moriya": _2, "naka": _2, "namegata": _2, "oarai": _2, "ogawa": _2, "omitama": _2, "ryugasaki": _2, "sakai": _2, "sakuragawa": _2, "shimodate": _2, "shimotsuma": _2, "shirosato": _2, "sowa": _2, "suifu": _2, "takahagi": _2, "tamatsukuri": _2, "tokai": _2, "tomobe": _2, "tone": _2, "toride": _2, "tsuchiura": _2, "tsukuba": _2, "uchihara": _2, "ushiku": _2, "yachiyo": _2, "yamagata": _2, "yawara": _2, "yuki": _2 }], "ishikawa": [1, { "anamizu": _2, "hakui": _2, "hakusan": _2, "kaga": _2, "kahoku": _2, "kanazawa": _2, "kawakita": _2, "komatsu": _2, "nakanoto": _2, "nanao": _2, "nomi": _2, "nonoichi": _2, "noto": _2, "shika": _2, "suzu": _2, "tsubata": _2, "tsurugi": _2, "uchinada": _2, "wajima": _2 }], "iwate": [1, { "fudai": _2, "fujisawa": _2, "hanamaki": _2, "hiraizumi": _2, "hirono": _2, "ichinohe": _2, "ichinoseki": _2, "iwaizumi": _2, "iwate": _2, "joboji": _2, "kamaishi": _2, "kanegasaki": _2, "karumai": _2, "kawai": _2, "kitakami": _2, "kuji": _2, "kunohe": _2, "kuzumaki": _2, "miyako": _2, "mizusawa": _2, "morioka": _2, "ninohe": _2, "noda": _2, "ofunato": _2, "oshu": _2, "otsuchi": _2, "rikuzentakata": _2, "shiwa": _2, "shizukuishi": _2, "sumita": _2, "tanohata": _2, "tono": _2, "yahaba": _2, "yamada": _2 }], "kagawa": [1, { "ayagawa": _2, "higashikagawa": _2, "kanonji": _2, "kotohira": _2, "manno": _2, "marugame": _2, "mitoyo": _2, "naoshima": _2, "sanuki": _2, "tadotsu": _2, "takamatsu": _2, "tonosho": _2, "uchinomi": _2, "utazu": _2, "zentsuji": _2 }], "kagoshima": [1, { "akune": _2, "amami": _2, "hioki": _2, "isa": _2, "isen": _2, "izumi": _2, "kagoshima": _2, "kanoya": _2, "kawanabe": _2, "kinko": _2, "kouyama": _2, "makurazaki": _2, "matsumoto": _2, "minamitane": _2, "nakatane": _2, "nishinoomote": _2, "satsumasendai": _2, "soo": _2, "tarumizu": _2, "yusui": _2 }], "kanagawa": [1, { "aikawa": _2, "atsugi": _2, "ayase": _2, "chigasaki": _2, "ebina": _2, "fujisawa": _2, "hadano": _2, "hakone": _2, "hiratsuka": _2, "isehara": _2, "kaisei": _2, "kamakura": _2, "kiyokawa": _2, "matsuda": _2, "minamiashigara": _2, "miura": _2, "nakai": _2, "ninomiya": _2, "odawara": _2, "oi": _2, "oiso": _2, "sagamihara": _2, "samukawa": _2, "tsukui": _2, "yamakita": _2, "yamato": _2, "yokosuka": _2, "yugawara": _2, "zama": _2, "zushi": _2 }], "kochi": [1, { "aki": _2, "geisei": _2, "hidaka": _2, "higashitsuno": _2, "ino": _2, "kagami": _2, "kami": _2, "kitagawa": _2, "kochi": _2, "mihara": _2, "motoyama": _2, "muroto": _2, "nahari": _2, "nakamura": _2, "nankoku": _2, "nishitosa": _2, "niyodogawa": _2, "ochi": _2, "okawa": _2, "otoyo": _2, "otsuki": _2, "sakawa": _2, "sukumo": _2, "susaki": _2, "tosa": _2, "tosashimizu": _2, "toyo": _2, "tsuno": _2, "umaji": _2, "yasuda": _2, "yusuhara": _2 }], "kumamoto": [1, { "amakusa": _2, "arao": _2, "aso": _2, "choyo": _2, "gyokuto": _2, "kamiamakusa": _2, "kikuchi": _2, "kumamoto": _2, "mashiki": _2, "mifune": _2, "minamata": _2, "minamioguni": _2, "nagasu": _2, "nishihara": _2, "oguni": _2, "ozu": _2, "sumoto": _2, "takamori": _2, "uki": _2, "uto": _2, "yamaga": _2, "yamato": _2, "yatsushiro": _2 }], "kyoto": [1, { "ayabe": _2, "fukuchiyama": _2, "higashiyama": _2, "ide": _2, "ine": _2, "joyo": _2, "kameoka": _2, "kamo": _2, "kita": _2, "kizu": _2, "kumiyama": _2, "kyotamba": _2, "kyotanabe": _2, "kyotango": _2, "maizuru": _2, "minami": _2, "minamiyamashiro": _2, "miyazu": _2, "muko": _2, "nagaokakyo": _2, "nakagyo": _2, "nantan": _2, "oyamazaki": _2, "sakyo": _2, "seika": _2, "tanabe": _2, "uji": _2, "ujitawara": _2, "wazuka": _2, "yamashina": _2, "yawata": _2 }], "mie": [1, { "asahi": _2, "inabe": _2, "ise": _2, "kameyama": _2, "kawagoe": _2, "kiho": _2, "kisosaki": _2, "kiwa": _2, "komono": _2, "kumano": _2, "kuwana": _2, "matsusaka": _2, "meiwa": _2, "mihama": _2, "minamiise": _2, "misugi": _2, "miyama": _2, "nabari": _2, "shima": _2, "suzuka": _2, "tado": _2, "taiki": _2, "taki": _2, "tamaki": _2, "toba": _2, "tsu": _2, "udono": _2, "ureshino": _2, "watarai": _2, "yokkaichi": _2 }], "miyagi": [1, { "furukawa": _2, "higashimatsushima": _2, "ishinomaki": _2, "iwanuma": _2, "kakuda": _2, "kami": _2, "kawasaki": _2, "marumori": _2, "matsushima": _2, "minamisanriku": _2, "misato": _2, "murata": _2, "natori": _2, "ogawara": _2, "ohira": _2, "onagawa": _2, "osaki": _2, "rifu": _2, "semine": _2, "shibata": _2, "shichikashuku": _2, "shikama": _2, "shiogama": _2, "shiroishi": _2, "tagajo": _2, "taiwa": _2, "tome": _2, "tomiya": _2, "wakuya": _2, "watari": _2, "yamamoto": _2, "zao": _2 }], "miyazaki": [1, { "aya": _2, "ebino": _2, "gokase": _2, "hyuga": _2, "kadogawa": _2, "kawaminami": _2, "kijo": _2, "kitagawa": _2, "kitakata": _2, "kitaura": _2, "kobayashi": _2, "kunitomi": _2, "kushima": _2, "mimata": _2, "miyakonojo": _2, "miyazaki": _2, "morotsuka": _2, "nichinan": _2, "nishimera": _2, "nobeoka": _2, "saito": _2, "shiiba": _2, "shintomi": _2, "takaharu": _2, "takanabe": _2, "takazaki": _2, "tsuno": _2 }], "nagano": [1, { "achi": _2, "agematsu": _2, "anan": _2, "aoki": _2, "asahi": _2, "azumino": _2, "chikuhoku": _2, "chikuma": _2, "chino": _2, "fujimi": _2, "hakuba": _2, "hara": _2, "hiraya": _2, "iida": _2, "iijima": _2, "iiyama": _2, "iizuna": _2, "ikeda": _2, "ikusaka": _2, "ina": _2, "karuizawa": _2, "kawakami": _2, "kiso": _2, "kisofukushima": _2, "kitaaiki": _2, "komagane": _2, "komoro": _2, "matsukawa": _2, "matsumoto": _2, "miasa": _2, "minamiaiki": _2, "minamimaki": _2, "minamiminowa": _2, "minowa": _2, "miyada": _2, "miyota": _2, "mochizuki": _2, "nagano": _2, "nagawa": _2, "nagiso": _2, "nakagawa": _2, "nakano": _2, "nozawaonsen": _2, "obuse": _2, "ogawa": _2, "okaya": _2, "omachi": _2, "omi": _2, "ookuwa": _2, "ooshika": _2, "otaki": _2, "otari": _2, "sakae": _2, "sakaki": _2, "saku": _2, "sakuho": _2, "shimosuwa": _2, "shinanomachi": _2, "shiojiri": _2, "suwa": _2, "suzaka": _2, "takagi": _2, "takamori": _2, "takayama": _2, "tateshina": _2, "tatsuno": _2, "togakushi": _2, "togura": _2, "tomi": _2, "ueda": _2, "wada": _2, "yamagata": _2, "yamanouchi": _2, "yasaka": _2, "yasuoka": _2 }], "nagasaki": [1, { "chijiwa": _2, "futsu": _2, "goto": _2, "hasami": _2, "hirado": _2, "iki": _2, "isahaya": _2, "kawatana": _2, "kuchinotsu": _2, "matsuura": _2, "nagasaki": _2, "obama": _2, "omura": _2, "oseto": _2, "saikai": _2, "sasebo": _2, "seihi": _2, "shimabara": _2, "shinkamigoto": _2, "togitsu": _2, "tsushima": _2, "unzen": _2 }], "nara": [1, { "ando": _2, "gose": _2, "heguri": _2, "higashiyoshino": _2, "ikaruga": _2, "ikoma": _2, "kamikitayama": _2, "kanmaki": _2, "kashiba": _2, "kashihara": _2, "katsuragi": _2, "kawai": _2, "kawakami": _2, "kawanishi": _2, "koryo": _2, "kurotaki": _2, "mitsue": _2, "miyake": _2, "nara": _2, "nosegawa": _2, "oji": _2, "ouda": _2, "oyodo": _2, "sakurai": _2, "sango": _2, "shimoichi": _2, "shimokitayama": _2, "shinjo": _2, "soni": _2, "takatori": _2, "tawaramoto": _2, "tenkawa": _2, "tenri": _2, "uda": _2, "yamatokoriyama": _2, "yamatotakada": _2, "yamazoe": _2, "yoshino": _2 }], "niigata": [1, { "aga": _2, "agano": _2, "gosen": _2, "itoigawa": _2, "izumozaki": _2, "joetsu": _2, "kamo": _2, "kariwa": _2, "kashiwazaki": _2, "minamiuonuma": _2, "mitsuke": _2, "muika": _2, "murakami": _2, "myoko": _2, "nagaoka": _2, "niigata": _2, "ojiya": _2, "omi": _2, "sado": _2, "sanjo": _2, "seiro": _2, "seirou": _2, "sekikawa": _2, "shibata": _2, "tagami": _2, "tainai": _2, "tochio": _2, "tokamachi": _2, "tsubame": _2, "tsunan": _2, "uonuma": _2, "yahiko": _2, "yoita": _2, "yuzawa": _2 }], "oita": [1, { "beppu": _2, "bungoono": _2, "bungotakada": _2, "hasama": _2, "hiji": _2, "himeshima": _2, "hita": _2, "kamitsue": _2, "kokonoe": _2, "kuju": _2, "kunisaki": _2, "kusu": _2, "oita": _2, "saiki": _2, "taketa": _2, "tsukumi": _2, "usa": _2, "usuki": _2, "yufu": _2 }], "okayama": [1, { "akaiwa": _2, "asakuchi": _2, "bizen": _2, "hayashima": _2, "ibara": _2, "kagamino": _2, "kasaoka": _2, "kibichuo": _2, "kumenan": _2, "kurashiki": _2, "maniwa": _2, "misaki": _2, "nagi": _2, "niimi": _2, "nishiawakura": _2, "okayama": _2, "satosho": _2, "setouchi": _2, "shinjo": _2, "shoo": _2, "soja": _2, "takahashi": _2, "tamano": _2, "tsuyama": _2, "wake": _2, "yakage": _2 }], "okinawa": [1, { "aguni": _2, "ginowan": _2, "ginoza": _2, "gushikami": _2, "haebaru": _2, "higashi": _2, "hirara": _2, "iheya": _2, "ishigaki": _2, "ishikawa": _2, "itoman": _2, "izena": _2, "kadena": _2, "kin": _2, "kitadaito": _2, "kitanakagusuku": _2, "kumejima": _2, "kunigami": _2, "minamidaito": _2, "motobu": _2, "nago": _2, "naha": _2, "nakagusuku": _2, "nakijin": _2, "nanjo": _2, "nishihara": _2, "ogimi": _2, "okinawa": _2, "onna": _2, "shimoji": _2, "taketomi": _2, "tarama": _2, "tokashiki": _2, "tomigusuku": _2, "tonaki": _2, "urasoe": _2, "uruma": _2, "yaese": _2, "yomitan": _2, "yonabaru": _2, "yonaguni": _2, "zamami": _2 }], "osaka": [1, { "abeno": _2, "chihayaakasaka": _2, "chuo": _2, "daito": _2, "fujiidera": _2, "habikino": _2, "hannan": _2, "higashiosaka": _2, "higashisumiyoshi": _2, "higashiyodogawa": _2, "hirakata": _2, "ibaraki": _2, "ikeda": _2, "izumi": _2, "izumiotsu": _2, "izumisano": _2, "kadoma": _2, "kaizuka": _2, "kanan": _2, "kashiwara": _2, "katano": _2, "kawachinagano": _2, "kishiwada": _2, "kita": _2, "kumatori": _2, "matsubara": _2, "minato": _2, "minoh": _2, "misaki": _2, "moriguchi": _2, "neyagawa": _2, "nishi": _2, "nose": _2, "osakasayama": _2, "sakai": _2, "sayama": _2, "sennan": _2, "settsu": _2, "shijonawate": _2, "shimamoto": _2, "suita": _2, "tadaoka": _2, "taishi": _2, "tajiri": _2, "takaishi": _2, "takatsuki": _2, "tondabayashi": _2, "toyonaka": _2, "toyono": _2, "yao": _2 }], "saga": [1, { "ariake": _2, "arita": _2, "fukudomi": _2, "genkai": _2, "hamatama": _2, "hizen": _2, "imari": _2, "kamimine": _2, "kanzaki": _2, "karatsu": _2, "kashima": _2, "kitagata": _2, "kitahata": _2, "kiyama": _2, "kouhoku": _2, "kyuragi": _2, "nishiarita": _2, "ogi": _2, "omachi": _2, "ouchi": _2, "saga": _2, "shiroishi": _2, "taku": _2, "tara": _2, "tosu": _2, "yoshinogari": _2 }], "saitama": [1, { "arakawa": _2, "asaka": _2, "chichibu": _2, "fujimi": _2, "fujimino": _2, "fukaya": _2, "hanno": _2, "hanyu": _2, "hasuda": _2, "hatogaya": _2, "hatoyama": _2, "hidaka": _2, "higashichichibu": _2, "higashimatsuyama": _2, "honjo": _2, "ina": _2, "iruma": _2, "iwatsuki": _2, "kamiizumi": _2, "kamikawa": _2, "kamisato": _2, "kasukabe": _2, "kawagoe": _2, "kawaguchi": _2, "kawajima": _2, "kazo": _2, "kitamoto": _2, "koshigaya": _2, "kounosu": _2, "kuki": _2, "kumagaya": _2, "matsubushi": _2, "minano": _2, "misato": _2, "miyashiro": _2, "miyoshi": _2, "moroyama": _2, "nagatoro": _2, "namegawa": _2, "niiza": _2, "ogano": _2, "ogawa": _2, "ogose": _2, "okegawa": _2, "omiya": _2, "otaki": _2, "ranzan": _2, "ryokami": _2, "saitama": _2, "sakado": _2, "satte": _2, "sayama": _2, "shiki": _2, "shiraoka": _2, "soka": _2, "sugito": _2, "toda": _2, "tokigawa": _2, "tokorozawa": _2, "tsurugashima": _2, "urawa": _2, "warabi": _2, "yashio": _2, "yokoze": _2, "yono": _2, "yorii": _2, "yoshida": _2, "yoshikawa": _2, "yoshimi": _2 }], "shiga": [1, { "aisho": _2, "gamo": _2, "higashiomi": _2, "hikone": _2, "koka": _2, "konan": _2, "kosei": _2, "koto": _2, "kusatsu": _2, "maibara": _2, "moriyama": _2, "nagahama": _2, "nishiazai": _2, "notogawa": _2, "omihachiman": _2, "otsu": _2, "ritto": _2, "ryuoh": _2, "takashima": _2, "takatsuki": _2, "torahime": _2, "toyosato": _2, "yasu": _2 }], "shimane": [1, { "akagi": _2, "ama": _2, "gotsu": _2, "hamada": _2, "higashiizumo": _2, "hikawa": _2, "hikimi": _2, "izumo": _2, "kakinoki": _2, "masuda": _2, "matsue": _2, "misato": _2, "nishinoshima": _2, "ohda": _2, "okinoshima": _2, "okuizumo": _2, "shimane": _2, "tamayu": _2, "tsuwano": _2, "unnan": _2, "yakumo": _2, "yasugi": _2, "yatsuka": _2 }], "shizuoka": [1, { "arai": _2, "atami": _2, "fuji": _2, "fujieda": _2, "fujikawa": _2, "fujinomiya": _2, "fukuroi": _2, "gotemba": _2, "haibara": _2, "hamamatsu": _2, "higashiizu": _2, "ito": _2, "iwata": _2, "izu": _2, "izunokuni": _2, "kakegawa": _2, "kannami": _2, "kawanehon": _2, "kawazu": _2, "kikugawa": _2, "kosai": _2, "makinohara": _2, "matsuzaki": _2, "minamiizu": _2, "mishima": _2, "morimachi": _2, "nishiizu": _2, "numazu": _2, "omaezaki": _2, "shimada": _2, "shimizu": _2, "shimoda": _2, "shizuoka": _2, "susono": _2, "yaizu": _2, "yoshida": _2 }], "tochigi": [1, { "ashikaga": _2, "bato": _2, "haga": _2, "ichikai": _2, "iwafune": _2, "kaminokawa": _2, "kanuma": _2, "karasuyama": _2, "kuroiso": _2, "mashiko": _2, "mibu": _2, "moka": _2, "motegi": _2, "nasu": _2, "nasushiobara": _2, "nikko": _2, "nishikata": _2, "nogi": _2, "ohira": _2, "ohtawara": _2, "oyama": _2, "sakura": _2, "sano": _2, "shimotsuke": _2, "shioya": _2, "takanezawa": _2, "tochigi": _2, "tsuga": _2, "ujiie": _2, "utsunomiya": _2, "yaita": _2 }], "tokushima": [1, { "aizumi": _2, "anan": _2, "ichiba": _2, "itano": _2, "kainan": _2, "komatsushima": _2, "matsushige": _2, "mima": _2, "minami": _2, "miyoshi": _2, "mugi": _2, "nakagawa": _2, "naruto": _2, "sanagochi": _2, "shishikui": _2, "tokushima": _2, "wajiki": _2 }], "tokyo": [1, { "adachi": _2, "akiruno": _2, "akishima": _2, "aogashima": _2, "arakawa": _2, "bunkyo": _2, "chiyoda": _2, "chofu": _2, "chuo": _2, "edogawa": _2, "fuchu": _2, "fussa": _2, "hachijo": _2, "hachioji": _2, "hamura": _2, "higashikurume": _2, "higashimurayama": _2, "higashiyamato": _2, "hino": _2, "hinode": _2, "hinohara": _2, "inagi": _2, "itabashi": _2, "katsushika": _2, "kita": _2, "kiyose": _2, "kodaira": _2, "koganei": _2, "kokubunji": _2, "komae": _2, "koto": _2, "kouzushima": _2, "kunitachi": _2, "machida": _2, "meguro": _2, "minato": _2, "mitaka": _2, "mizuho": _2, "musashimurayama": _2, "musashino": _2, "nakano": _2, "nerima": _2, "ogasawara": _2, "okutama": _2, "ome": _2, "oshima": _2, "ota": _2, "setagaya": _2, "shibuya": _2, "shinagawa": _2, "shinjuku": _2, "suginami": _2, "sumida": _2, "tachikawa": _2, "taito": _2, "tama": _2, "toshima": _2 }], "tottori": [1, { "chizu": _2, "hino": _2, "kawahara": _2, "koge": _2, "kotoura": _2, "misasa": _2, "nanbu": _2, "nichinan": _2, "sakaiminato": _2, "tottori": _2, "wakasa": _2, "yazu": _2, "yonago": _2 }], "toyama": [1, { "asahi": _2, "fuchu": _2, "fukumitsu": _2, "funahashi": _2, "himi": _2, "imizu": _2, "inami": _2, "johana": _2, "kamiichi": _2, "kurobe": _2, "nakaniikawa": _2, "namerikawa": _2, "nanto": _2, "nyuzen": _2, "oyabe": _2, "taira": _2, "takaoka": _2, "tateyama": _2, "toga": _2, "tonami": _2, "toyama": _2, "unazuki": _2, "uozu": _2, "yamada": _2 }], "wakayama": [1, { "arida": _2, "aridagawa": _2, "gobo": _2, "hashimoto": _2, "hidaka": _2, "hirogawa": _2, "inami": _2, "iwade": _2, "kainan": _2, "kamitonda": _2, "katsuragi": _2, "kimino": _2, "kinokawa": _2, "kitayama": _2, "koya": _2, "koza": _2, "kozagawa": _2, "kudoyama": _2, "kushimoto": _2, "mihama": _2, "misato": _2, "nachikatsuura": _2, "shingu": _2, "shirahama": _2, "taiji": _2, "tanabe": _2, "wakayama": _2, "yuasa": _2, "yura": _2 }], "yamagata": [1, { "asahi": _2, "funagata": _2, "higashine": _2, "iide": _2, "kahoku": _2, "kaminoyama": _2, "kaneyama": _2, "kawanishi": _2, "mamurogawa": _2, "mikawa": _2, "murayama": _2, "nagai": _2, "nakayama": _2, "nanyo": _2, "nishikawa": _2, "obanazawa": _2, "oe": _2, "oguni": _2, "ohkura": _2, "oishida": _2, "sagae": _2, "sakata": _2, "sakegawa": _2, "shinjo": _2, "shirataka": _2, "shonai": _2, "takahata": _2, "tendo": _2, "tozawa": _2, "tsuruoka": _2, "yamagata": _2, "yamanobe": _2, "yonezawa": _2, "yuza": _2 }], "yamaguchi": [1, { "abu": _2, "hagi": _2, "hikari": _2, "hofu": _2, "iwakuni": _2, "kudamatsu": _2, "mitou": _2, "nagato": _2, "oshima": _2, "shimonoseki": _2, "shunan": _2, "tabuse": _2, "tokuyama": _2, "toyota": _2, "ube": _2, "yuu": _2 }], "yamanashi": [1, { "chuo": _2, "doshi": _2, "fuefuki": _2, "fujikawa": _2, "fujikawaguchiko": _2, "fujiyoshida": _2, "hayakawa": _2, "hokuto": _2, "ichikawamisato": _2, "kai": _2, "kofu": _2, "koshu": _2, "kosuge": _2, "minami-alps": _2, "minobu": _2, "nakamichi": _2, "nanbu": _2, "narusawa": _2, "nirasaki": _2, "nishikatsura": _2, "oshino": _2, "otsuki": _2, "showa": _2, "tabayama": _2, "tsuru": _2, "uenohara": _2, "yamanakako": _2, "yamanashi": _2 }], "xn--ehqz56n": _2, "\u4E09\u91CD": _2, "xn--1lqs03n": _2, "\u4EAC\u90FD": _2, "xn--qqqt11m": _2, "\u4F50\u8CC0": _2, "xn--f6qx53a": _2, "\u5175\u5EAB": _2, "xn--djrs72d6uy": _2, "\u5317\u6D77\u9053": _2, "xn--mkru45i": _2, "\u5343\u8449": _2, "xn--0trq7p7nn": _2, "\u548C\u6B4C\u5C71": _2, "xn--5js045d": _2, "\u57FC\u7389": _2, "xn--kbrq7o": _2, "\u5927\u5206": _2, "xn--pssu33l": _2, "\u5927\u962A": _2, "xn--ntsq17g": _2, "\u5948\u826F": _2, "xn--uisz3g": _2, "\u5BAE\u57CE": _2, "xn--6btw5a": _2, "\u5BAE\u5D0E": _2, "xn--1ctwo": _2, "\u5BCC\u5C71": _2, "xn--6orx2r": _2, "\u5C71\u53E3": _2, "xn--rht61e": _2, "\u5C71\u5F62": _2, "xn--rht27z": _2, "\u5C71\u68A8": _2, "xn--nit225k": _2, "\u5C90\u961C": _2, "xn--rht3d": _2, "\u5CA1\u5C71": _2, "xn--djty4k": _2, "\u5CA9\u624B": _2, "xn--klty5x": _2, "\u5CF6\u6839": _2, "xn--kltx9a": _2, "\u5E83\u5CF6": _2, "xn--kltp7d": _2, "\u5FB3\u5CF6": _2, "xn--c3s14m": _2, "\u611B\u5A9B": _2, "xn--vgu402c": _2, "\u611B\u77E5": _2, "xn--efvn9s": _2, "\u65B0\u6F5F": _2, "xn--1lqs71d": _2, "\u6771\u4EAC": _2, "xn--4pvxs": _2, "\u6803\u6728": _2, "xn--uuwu58a": _2, "\u6C96\u7E04": _2, "xn--zbx025d": _2, "\u6ECB\u8CC0": _2, "xn--8pvr4u": _2, "\u718A\u672C": _2, "xn--5rtp49c": _2, "\u77F3\u5DDD": _2, "xn--ntso0iqx3a": _2, "\u795E\u5948\u5DDD": _2, "xn--elqq16h": _2, "\u798F\u4E95": _2, "xn--4it168d": _2, "\u798F\u5CA1": _2, "xn--klt787d": _2, "\u798F\u5CF6": _2, "xn--rny31h": _2, "\u79CB\u7530": _2, "xn--7t0a264c": _2, "\u7FA4\u99AC": _2, "xn--uist22h": _2, "\u8328\u57CE": _2, "xn--8ltr62k": _2, "\u9577\u5D0E": _2, "xn--2m4a15e": _2, "\u9577\u91CE": _2, "xn--32vp30h": _2, "\u9752\u68EE": _2, "xn--4it797k": _2, "\u9759\u5CA1": _2, "xn--5rtq34k": _2, "\u9999\u5DDD": _2, "xn--k7yn95e": _2, "\u9AD8\u77E5": _2, "xn--tor131o": _2, "\u9CE5\u53D6": _2, "xn--d5qv7z876c": _2, "\u9E7F\u5150\u5CF6": _2, "kawasaki": _21, "kitakyushu": _21, "kobe": _21, "nagoya": _21, "sapporo": _21, "sendai": _21, "yokohama": _21, "buyshop": _3, "fashionstore": _3, "handcrafted": _3, "kawaiishop": _3, "supersale": _3, "theshop": _3, "0am": _3, "0g0": _3, "0j0": _3, "0t0": _3, "mydns": _3, "pgw": _3, "wjg": _3, "usercontent": _3, "angry": _3, "babyblue": _3, "babymilk": _3, "backdrop": _3, "bambina": _3, "bitter": _3, "blush": _3, "boo": _3, "boy": _3, "boyfriend": _3, "but": _3, "candypop": _3, "capoo": _3, "catfood": _3, "cheap": _3, "chicappa": _3, "chillout": _3, "chips": _3, "chowder": _3, "chu": _3, "ciao": _3, "cocotte": _3, "coolblog": _3, "cranky": _3, "cutegirl": _3, "daa": _3, "deca": _3, "deci": _3, "digick": _3, "egoism": _3, "fakefur": _3, "fem": _3, "flier": _3, "floppy": _3, "fool": _3, "frenchkiss": _3, "girlfriend": _3, "girly": _3, "gloomy": _3, "gonna": _3, "greater": _3, "hacca": _3, "heavy": _3, "her": _3, "hiho": _3, "hippy": _3, "holy": _3, "hungry": _3, "icurus": _3, "itigo": _3, "jellybean": _3, "kikirara": _3, "kill": _3, "kilo": _3, "kuron": _3, "littlestar": _3, "lolipopmc": _3, "lolitapunk": _3, "lomo": _3, "lovepop": _3, "lovesick": _3, "main": _3, "mods": _3, "mond": _3, "mongolian": _3, "moo": _3, "namaste": _3, "nikita": _3, "nobushi": _3, "noor": _3, "oops": _3, "parallel": _3, "parasite": _3, "pecori": _3, "peewee": _3, "penne": _3, "pepper": _3, "perma": _3, "pigboat": _3, "pinoko": _3, "punyu": _3, "pupu": _3, "pussycat": _3, "pya": _3, "raindrop": _3, "readymade": _3, "sadist": _3, "schoolbus": _3, "secret": _3, "staba": _3, "stripper": _3, "sub": _3, "sunnyday": _3, "thick": _3, "tonkotsu": _3, "under": _3, "upper": _3, "velvet": _3, "verse": _3, "versus": _3, "vivian": _3, "watson": _3, "weblike": _3, "whitesnow": _3, "zombie": _3, "hateblo": _3, "hatenablog": _3, "hatenadiary": _3, "2-d": _3, "bona": _3, "crap": _3, "daynight": _3, "eek": _3, "flop": _3, "halfmoon": _3, "jeez": _3, "matrix": _3, "mimoza": _3, "netgamers": _3, "nyanta": _3, "o0o0": _3, "rdy": _3, "rgr": _3, "rulez": _3, "sakurastorage": [0, { "isk01": _60, "isk02": _60 }], "saloon": _3, "sblo": _3, "skr": _3, "tank": _3, "uh-oh": _3, "undo": _3, "webaccel": [0, { "rs": _3, "user": _3 }], "websozai": _3, "xii": _3 }], "ke": [1, { "ac": _2, "co": _2, "go": _2, "info": _2, "me": _2, "mobi": _2, "ne": _2, "or": _2, "sc": _2 }], "kg": [1, { "com": _2, "edu": _2, "gov": _2, "mil": _2, "net": _2, "org": _2, "us": _3, "xx": _3, "ae": _3 }], "kh": _4, "ki": _61, "km": [1, { "ass": _2, "com": _2, "edu": _2, "gov": _2, "mil": _2, "nom": _2, "org": _2, "prd": _2, "tm": _2, "asso": _2, "coop": _2, "gouv": _2, "medecin": _2, "notaires": _2, "pharmaciens": _2, "presse": _2, "veterinaire": _2 }], "kn": [1, { "edu": _2, "gov": _2, "net": _2, "org": _2 }], "kp": [1, { "com": _2, "edu": _2, "gov": _2, "org": _2, "rep": _2, "tra": _2 }], "kr": [1, { "ac": _2, "ai": _2, "co": _2, "es": _2, "go": _2, "hs": _2, "io": _2, "it": _2, "kg": _2, "me": _2, "mil": _2, "ms": _2, "ne": _2, "or": _2, "pe": _2, "re": _2, "sc": _2, "busan": _2, "chungbuk": _2, "chungnam": _2, "daegu": _2, "daejeon": _2, "gangwon": _2, "gwangju": _2, "gyeongbuk": _2, "gyeonggi": _2, "gyeongnam": _2, "incheon": _2, "jeju": _2, "jeonbuk": _2, "jeonnam": _2, "seoul": _2, "ulsan": _2, "c01": _3, "eliv-api": _3, "eliv-cdn": _3, "eliv-dns": _3, "mmv": _3, "vki": _3 }], "kw": [1, { "com": _2, "edu": _2, "emb": _2, "gov": _2, "ind": _2, "net": _2, "org": _2 }], "ky": _49, "kz": [1, { "com": _2, "edu": _2, "gov": _2, "mil": _2, "net": _2, "org": _2, "jcloud": _3 }], "la": [1, { "com": _2, "edu": _2, "gov": _2, "info": _2, "int": _2, "net": _2, "org": _2, "per": _2, "bnr": _3 }], "lb": _4, "lc": [1, { "co": _2, "com": _2, "edu": _2, "gov": _2, "net": _2, "org": _2, "oy": _3 }], "li": _2, "lk": [1, { "ac": _2, "assn": _2, "com": _2, "edu": _2, "gov": _2, "grp": _2, "hotel": _2, "int": _2, "ltd": _2, "net": _2, "ngo": _2, "org": _2, "sch": _2, "soc": _2, "web": _2 }], "lr": _4, "ls": [1, { "ac": _2, "biz": _2, "co": _2, "edu": _2, "gov": _2, "info": _2, "net": _2, "org": _2, "sc": _2 }], "lt": _10, "lu": [1, { "123website": _3 }], "lv": [1, { "asn": _2, "com": _2, "conf": _2, "edu": _2, "gov": _2, "id": _2, "mil": _2, "net": _2, "org": _2 }], "ly": [1, { "com": _2, "edu": _2, "gov": _2, "id": _2, "med": _2, "net": _2, "org": _2, "plc": _2, "sch": _2 }], "ma": [1, { "ac": _2, "co": _2, "gov": _2, "net": _2, "org": _2, "press": _2 }], "mc": [1, { "asso": _2, "tm": _2 }], "md": [1, { "ir": _3 }], "me": [1, { "ac": _2, "co": _2, "edu": _2, "gov": _2, "its": _2, "net": _2, "org": _2, "priv": _2, "c66": _3, "craft": _3, "edgestack": _3, "mybox": _3, "filegear": _3, "hooc": [0, { "seprox": _3 }], "filegear-sg": _3, "lohmus": _3, "barsy": _3, "mcdir": _3, "brasilia": _3, "ddns": _3, "dnsfor": _3, "hopto": _3, "loginto": _3, "noip": _3, "webhop": _3, "soundcast": _3, "tcp4": _3, "vp4": _3, "diskstation": _3, "dscloud": _3, "i234": _3, "myds": _3, "synology": _3, "transip": _48, "nohost": _3 }], "mg": [1, { "co": _2, "com": _2, "edu": _2, "gov": _2, "mil": _2, "nom": _2, "org": _2, "prd": _2 }], "mh": _2, "mil": _2, "mk": [1, { "com": _2, "edu": _2, "gov": _2, "inf": _2, "name": _2, "net": _2, "org": _2 }], "ml": [1, { "ac": _2, "art": _2, "asso": _2, "com": _2, "edu": _2, "gouv": _2, "gov": _2, "info": _2, "inst": _2, "net": _2, "org": _2, "pr": _2, "presse": _2 }], "mm": _21, "mn": [1, { "edu": _2, "gov": _2, "org": _2, "nyc": _3 }], "mo": _4, "mobi": [1, { "barsy": _3, "dscloud": _3 }], "mp": [1, { "ju": _3 }], "mq": _2, "mr": _10, "ms": [1, { "com": _2, "edu": _2, "gov": _2, "net": _2, "org": _2, "minisite": _3 }], "mt": _49, "mu": [1, { "ac": _2, "co": _2, "com": _2, "gov": _2, "net": _2, "or": _2, "org": _2 }], "museum": _2, "mv": [1, { "aero": _2, "biz": _2, "com": _2, "coop": _2, "edu": _2, "gov": _2, "info": _2, "int": _2, "mil": _2, "museum": _2, "name": _2, "net": _2, "org": _2, "pro": _2 }], "mw": [1, { "ac": _2, "biz": _2, "co": _2, "com": _2, "coop": _2, "edu": _2, "gov": _2, "int": _2, "net": _2, "org": _2 }], "mx": [1, { "com": _2, "edu": _2, "gob": _2, "net": _2, "org": _2 }], "my": [1, { "biz": _2, "com": _2, "edu": _2, "gov": _2, "mil": _2, "name": _2, "net": _2, "org": _2 }], "mz": [1, { "ac": _2, "adv": _2, "co": _2, "edu": _2, "gov": _2, "mil": _2, "net": _2, "org": _2 }], "na": [1, { "alt": _2, "co": _2, "com": _2, "gov": _2, "net": _2, "org": _2 }], "name": [1, { "her": _64, "his": _64, "ispmanager": _3, "keenetic": _3 }], "nc": [1, { "asso": _2, "nom": _2 }], "ne": _2, "net": [1, { "adobeaemcloud": _3, "adobeio-static": _3, "adobeioruntime": _3, "akadns": _3, "akamai": _3, "akamai-staging": _3, "akamaiedge": _3, "akamaiedge-staging": _3, "akamaihd": _3, "akamaihd-staging": _3, "akamaiorigin": _3, "akamaiorigin-staging": _3, "akamaized": _3, "akamaized-staging": _3, "edgekey": _3, "edgekey-staging": _3, "edgesuite": _3, "edgesuite-staging": _3, "alwaysdata": _3, "myamaze": _3, "cloudfront": _3, "appudo": _3, "atlassian-dev": [0, { "prod": _56 }], "myfritz": _3, "shopselect": _3, "blackbaudcdn": _3, "boomla": _3, "bplaced": _3, "square7": _3, "cdn77": [0, { "r": _3 }], "cdn77-ssl": _3, "gb": _3, "hu": _3, "jp": _3, "se": _3, "uk": _3, "clickrising": _3, "ddns-ip": _3, "dns-cloud": _3, "dns-dynamic": _3, "cloudaccess": _3, "cloudflare": [2, { "cdn": _3 }], "cloudflareanycast": _56, "cloudflarecn": _56, "cloudflareglobal": _56, "ctfcloud": _3, "feste-ip": _3, "knx-server": _3, "static-access": _3, "cryptonomic": _6, "dattolocal": _3, "mydatto": _3, "debian": _3, "definima": _3, "deno": [2, { "sandbox": _3 }], "icp": _6, "de5": _3, "at-band-camp": _3, "blogdns": _3, "broke-it": _3, "buyshouses": _3, "dnsalias": _3, "dnsdojo": _3, "does-it": _3, "dontexist": _3, "dynalias": _3, "dynathome": _3, "endofinternet": _3, "from-az": _3, "from-co": _3, "from-la": _3, "from-ny": _3, "gets-it": _3, "ham-radio-op": _3, "homeftp": _3, "homeip": _3, "homelinux": _3, "homeunix": _3, "in-the-band": _3, "is-a-chef": _3, "is-a-geek": _3, "isa-geek": _3, "kicks-ass": _3, "office-on-the": _3, "podzone": _3, "scrapper-site": _3, "selfip": _3, "sells-it": _3, "servebbs": _3, "serveftp": _3, "thruhere": _3, "webhop": _3, "casacam": _3, "dynu": _3, "dynuddns": _3, "mysynology": _3, "opik": _3, "spryt": _3, "dynv6": _3, "twmail": _3, "ru": _3, "channelsdvr": [2, { "u": _3 }], "fastly": [0, { "freetls": _3, "map": _3, "prod": [0, { "a": _3, "global": _3 }], "ssl": [0, { "a": _3, "b": _3, "global": _3 }] }], "fastlylb": [2, { "map": _3 }], "keyword-on": _3, "live-on": _3, "server-on": _3, "cdn-edges": _3, "heteml": _3, "cloudfunctions": _3, "grafana-dev": _3, "iobb": _3, "moonscale": _3, "in-dsl": _3, "in-vpn": _3, "oninferno": _3, "botdash": _3, "apps-1and1": _3, "ipifony": _3, "cloudjiffy": [2, { "fra1-de": _3, "west1-us": _3 }], "elastx": [0, { "jls-sto1": _3, "jls-sto2": _3, "jls-sto3": _3 }], "massivegrid": [0, { "paas": [0, { "fr-1": _3, "lon-1": _3, "lon-2": _3, "ny-1": _3, "ny-2": _3, "sg-1": _3 }] }], "saveincloud": [0, { "jelastic": _3, "nordeste-idc": _3 }], "scaleforce": _50, "kinghost": _3, "uni5": _3, "krellian": _3, "ggff": _3, "localto": _6, "barsy": _3, "luyani": _3, "memset": _3, "azure-api": _3, "azure-mobile": _3, "azureedge": _3, "azurefd": _3, "azurestaticapps": [2, { "1": _3, "2": _3, "3": _3, "4": _3, "5": _3, "6": _3, "7": _3, "centralus": _3, "eastasia": _3, "eastus2": _3, "westeurope": _3, "westus2": _3 }], "azurewebsites": _3, "cloudapp": _3, "trafficmanager": _3, "usgovcloudapi": _66, "usgovcloudapp": _3, "usgovtrafficmanager": _3, "windows": _66, "mynetname": [0, { "sn": _3 }], "routingthecloud": _3, "bounceme": _3, "ddns": _3, "eating-organic": _3, "mydissent": _3, "myeffect": _3, "mymediapc": _3, "mypsx": _3, "mysecuritycamera": _3, "nhlfan": _3, "no-ip": _3, "pgafan": _3, "privatizehealthinsurance": _3, "redirectme": _3, "serveblog": _3, "serveminecraft": _3, "sytes": _3, "dnsup": _3, "hicam": _3, "now-dns": _3, "ownip": _3, "vpndns": _3, "cloudycluster": _3, "ovh": [0, { "hosting": _6, "webpaas": _6 }], "rackmaze": _3, "myradweb": _3, "in": _3, "subsc-pay": _3, "squares": _3, "schokokeks": _3, "firewall-gateway": _3, "seidat": _3, "senseering": _3, "siteleaf": _3, "mafelo": _3, "myspreadshop": _3, "vps-host": [2, { "jelastic": [0, { "atl": _3, "njs": _3, "ric": _3 }] }], "srcf": [0, { "soc": _3, "user": _3 }], "supabase": _3, "dsmynas": _3, "familyds": _3, "ts": [2, { "c": _6 }], "torproject": [2, { "pages": _3 }], "tunnelmole": _3, "vusercontent": _3, "reserve-online": _3, "localcert": _3, "community-pro": _3, "meinforum": _3, "yandexcloud": [2, { "storage": _3, "website": _3 }], "za": _3, "zabc": _3 }], "nf": [1, { "arts": _2, "com": _2, "firm": _2, "info": _2, "net": _2, "other": _2, "per": _2, "rec": _2, "store": _2, "web": _2 }], "ng": [1, { "com": _2, "edu": _2, "gov": _2, "i": _2, "mil": _2, "mobi": _2, "name": _2, "net": _2, "org": _2, "sch": _2, "biz": [2, { "co": _3, "dl": _3, "go": _3, "lg": _3, "on": _3 }], "col": _3, "firm": _3, "gen": _3, "ltd": _3, "ngo": _3, "plc": _3 }], "ni": [1, { "ac": _2, "biz": _2, "co": _2, "com": _2, "edu": _2, "gob": _2, "in": _2, "info": _2, "int": _2, "mil": _2, "net": _2, "nom": _2, "org": _2, "web": _2 }], "nl": [1, { "co": _3, "hosting-cluster": _3, "gov": _3, "khplay": _3, "123website": _3, "myspreadshop": _3, "transurl": _6, "cistron": _3, "demon": _3 }], "no": [1, { "fhs": _2, "folkebibl": _2, "fylkesbibl": _2, "idrett": _2, "museum": _2, "priv": _2, "vgs": _2, "dep": _2, "herad": _2, "kommune": _2, "mil": _2, "stat": _2, "aa": _67, "ah": _67, "bu": _67, "fm": _67, "hl": _67, "hm": _67, "jan-mayen": _67, "mr": _67, "nl": _67, "nt": _67, "of": _67, "ol": _67, "oslo": _67, "rl": _67, "sf": _67, "st": _67, "svalbard": _67, "tm": _67, "tr": _67, "va": _67, "vf": _67, "akrehamn": _2, "xn--krehamn-dxa": _2, "\xE5krehamn": _2, "algard": _2, "xn--lgrd-poac": _2, "\xE5lg\xE5rd": _2, "arna": _2, "bronnoysund": _2, "xn--brnnysund-m8ac": _2, "br\xF8nn\xF8ysund": _2, "brumunddal": _2, "bryne": _2, "drobak": _2, "xn--drbak-wua": _2, "dr\xF8bak": _2, "egersund": _2, "fetsund": _2, "floro": _2, "xn--flor-jra": _2, "flor\xF8": _2, "fredrikstad": _2, "hokksund": _2, "honefoss": _2, "xn--hnefoss-q1a": _2, "h\xF8nefoss": _2, "jessheim": _2, "jorpeland": _2, "xn--jrpeland-54a": _2, "j\xF8rpeland": _2, "kirkenes": _2, "kopervik": _2, "krokstadelva": _2, "langevag": _2, "xn--langevg-jxa": _2, "langev\xE5g": _2, "leirvik": _2, "mjondalen": _2, "xn--mjndalen-64a": _2, "mj\xF8ndalen": _2, "mo-i-rana": _2, "mosjoen": _2, "xn--mosjen-eya": _2, "mosj\xF8en": _2, "nesoddtangen": _2, "orkanger": _2, "osoyro": _2, "xn--osyro-wua": _2, "os\xF8yro": _2, "raholt": _2, "xn--rholt-mra": _2, "r\xE5holt": _2, "sandnessjoen": _2, "xn--sandnessjen-ogb": _2, "sandnessj\xF8en": _2, "skedsmokorset": _2, "slattum": _2, "spjelkavik": _2, "stathelle": _2, "stavern": _2, "stjordalshalsen": _2, "xn--stjrdalshalsen-sqb": _2, "stj\xF8rdalshalsen": _2, "tananger": _2, "tranby": _2, "vossevangen": _2, "aarborte": _2, "aejrie": _2, "afjord": _2, "xn--fjord-lra": _2, "\xE5fjord": _2, "agdenes": _2, "akershus": _68, "aknoluokta": _2, "xn--koluokta-7ya57h": _2, "\xE1k\u014Boluokta": _2, "al": _2, "xn--l-1fa": _2, "\xE5l": _2, "alaheadju": _2, "xn--laheadju-7ya": _2, "\xE1laheadju": _2, "alesund": _2, "xn--lesund-hua": _2, "\xE5lesund": _2, "alstahaug": _2, "alta": _2, "xn--lt-liac": _2, "\xE1lt\xE1": _2, "alvdal": _2, "amli": _2, "xn--mli-tla": _2, "\xE5mli": _2, "amot": _2, "xn--mot-tla": _2, "\xE5mot": _2, "andasuolo": _2, "andebu": _2, "andoy": _2, "xn--andy-ira": _2, "and\xF8y": _2, "ardal": _2, "xn--rdal-poa": _2, "\xE5rdal": _2, "aremark": _2, "arendal": _2, "xn--s-1fa": _2, "\xE5s": _2, "aseral": _2, "xn--seral-lra": _2, "\xE5seral": _2, "asker": _2, "askim": _2, "askoy": _2, "xn--asky-ira": _2, "ask\xF8y": _2, "askvoll": _2, "asnes": _2, "xn--snes-poa": _2, "\xE5snes": _2, "audnedaln": _2, "aukra": _2, "aure": _2, "aurland": _2, "aurskog-holand": _2, "xn--aurskog-hland-jnb": _2, "aurskog-h\xF8land": _2, "austevoll": _2, "austrheim": _2, "averoy": _2, "xn--avery-yua": _2, "aver\xF8y": _2, "badaddja": _2, "xn--bdddj-mrabd": _2, "b\xE5d\xE5ddj\xE5": _2, "xn--brum-voa": _2, "b\xE6rum": _2, "bahcavuotna": _2, "xn--bhcavuotna-s4a": _2, "b\xE1hcavuotna": _2, "bahccavuotna": _2, "xn--bhccavuotna-k7a": _2, "b\xE1hccavuotna": _2, "baidar": _2, "xn--bidr-5nac": _2, "b\xE1id\xE1r": _2, "bajddar": _2, "xn--bjddar-pta": _2, "b\xE1jddar": _2, "balat": _2, "xn--blt-elab": _2, "b\xE1l\xE1t": _2, "balestrand": _2, "ballangen": _2, "balsfjord": _2, "bamble": _2, "bardu": _2, "barum": _2, "batsfjord": _2, "xn--btsfjord-9za": _2, "b\xE5tsfjord": _2, "bearalvahki": _2, "xn--bearalvhki-y4a": _2, "bearalv\xE1hki": _2, "beardu": _2, "beiarn": _2, "berg": _2, "bergen": _2, "berlevag": _2, "xn--berlevg-jxa": _2, "berlev\xE5g": _2, "bievat": _2, "xn--bievt-0qa": _2, "biev\xE1t": _2, "bindal": _2, "birkenes": _2, "bjerkreim": _2, "bjugn": _2, "bodo": _2, "xn--bod-2na": _2, "bod\xF8": _2, "bokn": _2, "bomlo": _2, "xn--bmlo-gra": _2, "b\xF8mlo": _2, "bremanger": _2, "bronnoy": _2, "xn--brnny-wuac": _2, "br\xF8nn\xF8y": _2, "budejju": _2, "buskerud": _68, "bygland": _2, "bykle": _2, "cahcesuolo": _2, "xn--hcesuolo-7ya35b": _2, "\u010D\xE1hcesuolo": _2, "davvenjarga": _2, "xn--davvenjrga-y4a": _2, "davvenj\xE1rga": _2, "davvesiida": _2, "deatnu": _2, "dielddanuorri": _2, "divtasvuodna": _2, "divttasvuotna": _2, "donna": _2, "xn--dnna-gra": _2, "d\xF8nna": _2, "dovre": _2, "drammen": _2, "drangedal": _2, "dyroy": _2, "xn--dyry-ira": _2, "dyr\xF8y": _2, "eid": _2, "eidfjord": _2, "eidsberg": _2, "eidskog": _2, "eidsvoll": _2, "eigersund": _2, "elverum": _2, "enebakk": _2, "engerdal": _2, "etne": _2, "etnedal": _2, "evenassi": _2, "xn--eveni-0qa01ga": _2, "even\xE1\u0161\u0161i": _2, "evenes": _2, "evje-og-hornnes": _2, "farsund": _2, "fauske": _2, "fedje": _2, "fet": _2, "finnoy": _2, "xn--finny-yua": _2, "finn\xF8y": _2, "fitjar": _2, "fjaler": _2, "fjell": _2, "fla": _2, "xn--fl-zia": _2, "fl\xE5": _2, "flakstad": _2, "flatanger": _2, "flekkefjord": _2, "flesberg": _2, "flora": _2, "folldal": _2, "forde": _2, "xn--frde-gra": _2, "f\xF8rde": _2, "forsand": _2, "fosnes": _2, "xn--frna-woa": _2, "fr\xE6na": _2, "frana": _2, "frei": _2, "frogn": _2, "froland": _2, "frosta": _2, "froya": _2, "xn--frya-hra": _2, "fr\xF8ya": _2, "fuoisku": _2, "fuossko": _2, "fusa": _2, "fyresdal": _2, "gaivuotna": _2, "xn--givuotna-8ya": _2, "g\xE1ivuotna": _2, "galsa": _2, "xn--gls-elac": _2, "g\xE1ls\xE1": _2, "gamvik": _2, "gangaviika": _2, "xn--ggaviika-8ya47h": _2, "g\xE1\u014Bgaviika": _2, "gaular": _2, "gausdal": _2, "giehtavuoatna": _2, "gildeskal": _2, "xn--gildeskl-g0a": _2, "gildesk\xE5l": _2, "giske": _2, "gjemnes": _2, "gjerdrum": _2, "gjerstad": _2, "gjesdal": _2, "gjovik": _2, "xn--gjvik-wua": _2, "gj\xF8vik": _2, "gloppen": _2, "gol": _2, "gran": _2, "grane": _2, "granvin": _2, "gratangen": _2, "grimstad": _2, "grong": _2, "grue": _2, "gulen": _2, "guovdageaidnu": _2, "ha": _2, "xn--h-2fa": _2, "h\xE5": _2, "habmer": _2, "xn--hbmer-xqa": _2, "h\xE1bmer": _2, "hadsel": _2, "xn--hgebostad-g3a": _2, "h\xE6gebostad": _2, "hagebostad": _2, "halden": _2, "halsa": _2, "hamar": _2, "hamaroy": _2, "hammarfeasta": _2, "xn--hmmrfeasta-s4ac": _2, "h\xE1mm\xE1rfeasta": _2, "hammerfest": _2, "hapmir": _2, "xn--hpmir-xqa": _2, "h\xE1pmir": _2, "haram": _2, "hareid": _2, "harstad": _2, "hasvik": _2, "hattfjelldal": _2, "haugesund": _2, "hedmark": [0, { "os": _2, "valer": _2, "xn--vler-qoa": _2, "v\xE5ler": _2 }], "hemne": _2, "hemnes": _2, "hemsedal": _2, "hitra": _2, "hjartdal": _2, "hjelmeland": _2, "hobol": _2, "xn--hobl-ira": _2, "hob\xF8l": _2, "hof": _2, "hol": _2, "hole": _2, "holmestrand": _2, "holtalen": _2, "xn--holtlen-hxa": _2, "holt\xE5len": _2, "hordaland": [0, { "os": _2 }], "hornindal": _2, "horten": _2, "hoyanger": _2, "xn--hyanger-q1a": _2, "h\xF8yanger": _2, "hoylandet": _2, "xn--hylandet-54a": _2, "h\xF8ylandet": _2, "hurdal": _2, "hurum": _2, "hvaler": _2, "hyllestad": _2, "ibestad": _2, "inderoy": _2, "xn--indery-fya": _2, "inder\xF8y": _2, "iveland": _2, "ivgu": _2, "jevnaker": _2, "jolster": _2, "xn--jlster-bya": _2, "j\xF8lster": _2, "jondal": _2, "kafjord": _2, "xn--kfjord-iua": _2, "k\xE5fjord": _2, "karasjohka": _2, "xn--krjohka-hwab49j": _2, "k\xE1r\xE1\u0161johka": _2, "karasjok": _2, "karlsoy": _2, "karmoy": _2, "xn--karmy-yua": _2, "karm\xF8y": _2, "kautokeino": _2, "klabu": _2, "xn--klbu-woa": _2, "kl\xE6bu": _2, "klepp": _2, "kongsberg": _2, "kongsvinger": _2, "kraanghke": _2, "xn--kranghke-b0a": _2, "kr\xE5anghke": _2, "kragero": _2, "xn--krager-gya": _2, "krager\xF8": _2, "kristiansand": _2, "kristiansund": _2, "krodsherad": _2, "xn--krdsherad-m8a": _2, "kr\xF8dsherad": _2, "xn--kvfjord-nxa": _2, "kv\xE6fjord": _2, "xn--kvnangen-k0a": _2, "kv\xE6nangen": _2, "kvafjord": _2, "kvalsund": _2, "kvam": _2, "kvanangen": _2, "kvinesdal": _2, "kvinnherad": _2, "kviteseid": _2, "kvitsoy": _2, "xn--kvitsy-fya": _2, "kvits\xF8y": _2, "laakesvuemie": _2, "xn--lrdal-sra": _2, "l\xE6rdal": _2, "lahppi": _2, "xn--lhppi-xqa": _2, "l\xE1hppi": _2, "lardal": _2, "larvik": _2, "lavagis": _2, "lavangen": _2, "leangaviika": _2, "xn--leagaviika-52b": _2, "lea\u014Bgaviika": _2, "lebesby": _2, "leikanger": _2, "leirfjord": _2, "leka": _2, "leksvik": _2, "lenvik": _2, "lerdal": _2, "lesja": _2, "levanger": _2, "lier": _2, "lierne": _2, "lillehammer": _2, "lillesand": _2, "lindas": _2, "xn--linds-pra": _2, "lind\xE5s": _2, "lindesnes": _2, "loabat": _2, "xn--loabt-0qa": _2, "loab\xE1t": _2, "lodingen": _2, "xn--ldingen-q1a": _2, "l\xF8dingen": _2, "lom": _2, "loppa": _2, "lorenskog": _2, "xn--lrenskog-54a": _2, "l\xF8renskog": _2, "loten": _2, "xn--lten-gra": _2, "l\xF8ten": _2, "lund": _2, "lunner": _2, "luroy": _2, "xn--lury-ira": _2, "lur\xF8y": _2, "luster": _2, "lyngdal": _2, "lyngen": _2, "malatvuopmi": _2, "xn--mlatvuopmi-s4a": _2, "m\xE1latvuopmi": _2, "malselv": _2, "xn--mlselv-iua": _2, "m\xE5lselv": _2, "malvik": _2, "mandal": _2, "marker": _2, "marnardal": _2, "masfjorden": _2, "masoy": _2, "xn--msy-ula0h": _2, "m\xE5s\xF8y": _2, "matta-varjjat": _2, "xn--mtta-vrjjat-k7af": _2, "m\xE1tta-v\xE1rjjat": _2, "meland": _2, "meldal": _2, "melhus": _2, "meloy": _2, "xn--mely-ira": _2, "mel\xF8y": _2, "meraker": _2, "xn--merker-kua": _2, "mer\xE5ker": _2, "midsund": _2, "midtre-gauldal": _2, "moareke": _2, "xn--moreke-jua": _2, "mo\xE5reke": _2, "modalen": _2, "modum": _2, "molde": _2, "more-og-romsdal": [0, { "heroy": _2, "sande": _2 }], "xn--mre-og-romsdal-qqb": [0, { "xn--hery-ira": _2, "sande": _2 }], "m\xF8re-og-romsdal": [0, { "her\xF8y": _2, "sande": _2 }], "moskenes": _2, "moss": _2, "muosat": _2, "xn--muost-0qa": _2, "muos\xE1t": _2, "naamesjevuemie": _2, "xn--nmesjevuemie-tcba": _2, "n\xE5\xE5mesjevuemie": _2, "xn--nry-yla5g": _2, "n\xE6r\xF8y": _2, "namdalseid": _2, "namsos": _2, "namsskogan": _2, "nannestad": _2, "naroy": _2, "narviika": _2, "narvik": _2, "naustdal": _2, "navuotna": _2, "xn--nvuotna-hwa": _2, "n\xE1vuotna": _2, "nedre-eiker": _2, "nesna": _2, "nesodden": _2, "nesseby": _2, "nesset": _2, "nissedal": _2, "nittedal": _2, "nord-aurdal": _2, "nord-fron": _2, "nord-odal": _2, "norddal": _2, "nordkapp": _2, "nordland": [0, { "bo": _2, "xn--b-5ga": _2, "b\xF8": _2, "heroy": _2, "xn--hery-ira": _2, "her\xF8y": _2 }], "nordre-land": _2, "nordreisa": _2, "nore-og-uvdal": _2, "notodden": _2, "notteroy": _2, "xn--nttery-byae": _2, "n\xF8tter\xF8y": _2, "odda": _2, "oksnes": _2, "xn--ksnes-uua": _2, "\xF8ksnes": _2, "omasvuotna": _2, "oppdal": _2, "oppegard": _2, "xn--oppegrd-ixa": _2, "oppeg\xE5rd": _2, "orkdal": _2, "orland": _2, "xn--rland-uua": _2, "\xF8rland": _2, "orskog": _2, "xn--rskog-uua": _2, "\xF8rskog": _2, "orsta": _2, "xn--rsta-fra": _2, "\xF8rsta": _2, "osen": _2, "osteroy": _2, "xn--ostery-fya": _2, "oster\xF8y": _2, "ostfold": [0, { "valer": _2 }], "xn--stfold-9xa": [0, { "xn--vler-qoa": _2 }], "\xF8stfold": [0, { "v\xE5ler": _2 }], "ostre-toten": _2, "xn--stre-toten-zcb": _2, "\xF8stre-toten": _2, "overhalla": _2, "ovre-eiker": _2, "xn--vre-eiker-k8a": _2, "\xF8vre-eiker": _2, "oyer": _2, "xn--yer-zna": _2, "\xF8yer": _2, "oygarden": _2, "xn--ygarden-p1a": _2, "\xF8ygarden": _2, "oystre-slidre": _2, "xn--ystre-slidre-ujb": _2, "\xF8ystre-slidre": _2, "porsanger": _2, "porsangu": _2, "xn--porsgu-sta26f": _2, "pors\xE1\u014Bgu": _2, "porsgrunn": _2, "rade": _2, "xn--rde-ula": _2, "r\xE5de": _2, "radoy": _2, "xn--rady-ira": _2, "rad\xF8y": _2, "xn--rlingen-mxa": _2, "r\xE6lingen": _2, "rahkkeravju": _2, "xn--rhkkervju-01af": _2, "r\xE1hkker\xE1vju": _2, "raisa": _2, "xn--risa-5na": _2, "r\xE1isa": _2, "rakkestad": _2, "ralingen": _2, "rana": _2, "randaberg": _2, "rauma": _2, "rendalen": _2, "rennebu": _2, "rennesoy": _2, "xn--rennesy-v1a": _2, "rennes\xF8y": _2, "rindal": _2, "ringebu": _2, "ringerike": _2, "ringsaker": _2, "risor": _2, "xn--risr-ira": _2, "ris\xF8r": _2, "rissa": _2, "roan": _2, "rodoy": _2, "xn--rdy-0nab": _2, "r\xF8d\xF8y": _2, "rollag": _2, "romsa": _2, "romskog": _2, "xn--rmskog-bya": _2, "r\xF8mskog": _2, "roros": _2, "xn--rros-gra": _2, "r\xF8ros": _2, "rost": _2, "xn--rst-0na": _2, "r\xF8st": _2, "royken": _2, "xn--ryken-vua": _2, "r\xF8yken": _2, "royrvik": _2, "xn--ryrvik-bya": _2, "r\xF8yrvik": _2, "ruovat": _2, "rygge": _2, "salangen": _2, "salat": _2, "xn--slat-5na": _2, "s\xE1lat": _2, "xn--slt-elab": _2, "s\xE1l\xE1t": _2, "saltdal": _2, "samnanger": _2, "sandefjord": _2, "sandnes": _2, "sandoy": _2, "xn--sandy-yua": _2, "sand\xF8y": _2, "sarpsborg": _2, "sauda": _2, "sauherad": _2, "sel": _2, "selbu": _2, "selje": _2, "seljord": _2, "siellak": _2, "sigdal": _2, "siljan": _2, "sirdal": _2, "skanit": _2, "xn--sknit-yqa": _2, "sk\xE1nit": _2, "skanland": _2, "xn--sknland-fxa": _2, "sk\xE5nland": _2, "skaun": _2, "skedsmo": _2, "ski": _2, "skien": _2, "skierva": _2, "xn--skierv-uta": _2, "skierv\xE1": _2, "skiptvet": _2, "skjak": _2, "xn--skjk-soa": _2, "skj\xE5k": _2, "skjervoy": _2, "xn--skjervy-v1a": _2, "skjerv\xF8y": _2, "skodje": _2, "smola": _2, "xn--smla-hra": _2, "sm\xF8la": _2, "snaase": _2, "xn--snase-nra": _2, "sn\xE5ase": _2, "snasa": _2, "xn--snsa-roa": _2, "sn\xE5sa": _2, "snillfjord": _2, "snoasa": _2, "sogndal": _2, "sogne": _2, "xn--sgne-gra": _2, "s\xF8gne": _2, "sokndal": _2, "sola": _2, "solund": _2, "somna": _2, "xn--smna-gra": _2, "s\xF8mna": _2, "sondre-land": _2, "xn--sndre-land-0cb": _2, "s\xF8ndre-land": _2, "songdalen": _2, "sor-aurdal": _2, "xn--sr-aurdal-l8a": _2, "s\xF8r-aurdal": _2, "sor-fron": _2, "xn--sr-fron-q1a": _2, "s\xF8r-fron": _2, "sor-odal": _2, "xn--sr-odal-q1a": _2, "s\xF8r-odal": _2, "sor-varanger": _2, "xn--sr-varanger-ggb": _2, "s\xF8r-varanger": _2, "sorfold": _2, "xn--srfold-bya": _2, "s\xF8rfold": _2, "sorreisa": _2, "xn--srreisa-q1a": _2, "s\xF8rreisa": _2, "sortland": _2, "sorum": _2, "xn--srum-gra": _2, "s\xF8rum": _2, "spydeberg": _2, "stange": _2, "stavanger": _2, "steigen": _2, "steinkjer": _2, "stjordal": _2, "xn--stjrdal-s1a": _2, "stj\xF8rdal": _2, "stokke": _2, "stor-elvdal": _2, "stord": _2, "stordal": _2, "storfjord": _2, "strand": _2, "stranda": _2, "stryn": _2, "sula": _2, "suldal": _2, "sund": _2, "sunndal": _2, "surnadal": _2, "sveio": _2, "svelvik": _2, "sykkylven": _2, "tana": _2, "telemark": [0, { "bo": _2, "xn--b-5ga": _2, "b\xF8": _2 }], "time": _2, "tingvoll": _2, "tinn": _2, "tjeldsund": _2, "tjome": _2, "xn--tjme-hra": _2, "tj\xF8me": _2, "tokke": _2, "tolga": _2, "tonsberg": _2, "xn--tnsberg-q1a": _2, "t\xF8nsberg": _2, "torsken": _2, "xn--trna-woa": _2, "tr\xE6na": _2, "trana": _2, "tranoy": _2, "xn--trany-yua": _2, "tran\xF8y": _2, "troandin": _2, "trogstad": _2, "xn--trgstad-r1a": _2, "tr\xF8gstad": _2, "tromsa": _2, "tromso": _2, "xn--troms-zua": _2, "troms\xF8": _2, "trondheim": _2, "trysil": _2, "tvedestrand": _2, "tydal": _2, "tynset": _2, "tysfjord": _2, "tysnes": _2, "xn--tysvr-vra": _2, "tysv\xE6r": _2, "tysvar": _2, "ullensaker": _2, "ullensvang": _2, "ulvik": _2, "unjarga": _2, "xn--unjrga-rta": _2, "unj\xE1rga": _2, "utsira": _2, "vaapste": _2, "vadso": _2, "xn--vads-jra": _2, "vads\xF8": _2, "xn--vry-yla5g": _2, "v\xE6r\xF8y": _2, "vaga": _2, "xn--vg-yiab": _2, "v\xE5g\xE5": _2, "vagan": _2, "xn--vgan-qoa": _2, "v\xE5gan": _2, "vagsoy": _2, "xn--vgsy-qoa0j": _2, "v\xE5gs\xF8y": _2, "vaksdal": _2, "valle": _2, "vang": _2, "vanylven": _2, "vardo": _2, "xn--vard-jra": _2, "vard\xF8": _2, "varggat": _2, "xn--vrggt-xqad": _2, "v\xE1rgg\xE1t": _2, "varoy": _2, "vefsn": _2, "vega": _2, "vegarshei": _2, "xn--vegrshei-c0a": _2, "veg\xE5rshei": _2, "vennesla": _2, "verdal": _2, "verran": _2, "vestby": _2, "vestfold": [0, { "sande": _2 }], "vestnes": _2, "vestre-slidre": _2, "vestre-toten": _2, "vestvagoy": _2, "xn--vestvgy-ixa6o": _2, "vestv\xE5g\xF8y": _2, "vevelstad": _2, "vik": _2, "vikna": _2, "vindafjord": _2, "voagat": _2, "volda": _2, "voss": _2, "co": _3, "123hjemmeside": _3, "myspreadshop": _3 }], "np": _21, "nr": _61, "nu": [1, { "merseine": _3, "mine": _3, "shacknet": _3, "enterprisecloud": _3 }], "nz": [1, { "ac": _2, "co": _2, "cri": _2, "geek": _2, "gen": _2, "govt": _2, "health": _2, "iwi": _2, "kiwi": _2, "maori": _2, "xn--mori-qsa": _2, "m\u0101ori": _2, "mil": _2, "net": _2, "org": _2, "parliament": _2, "school": _2, "cloudns": _3 }], "om": [1, { "co": _2, "com": _2, "edu": _2, "gov": _2, "med": _2, "museum": _2, "net": _2, "org": _2, "pro": _2 }], "onion": _2, "org": [1, { "altervista": _3, "pimienta": _3, "poivron": _3, "potager": _3, "sweetpepper": _3, "cdn77": [0, { "c": _3, "rsc": _3 }], "cdn77-secure": [0, { "origin": [0, { "ssl": _3 }] }], "ae": _3, "cloudns": _3, "ip-dynamic": _3, "ddnss": _3, "dpdns": _3, "duckdns": _3, "tunk": _3, "blogdns": _3, "blogsite": _3, "boldlygoingnowhere": _3, "dnsalias": _3, "dnsdojo": _3, "doesntexist": _3, "dontexist": _3, "doomdns": _3, "dvrdns": _3, "dynalias": _3, "dyndns": [2, { "go": _3, "home": _3 }], "endofinternet": _3, "endoftheinternet": _3, "from-me": _3, "game-host": _3, "gotdns": _3, "hobby-site": _3, "homedns": _3, "homeftp": _3, "homelinux": _3, "homeunix": _3, "is-a-bruinsfan": _3, "is-a-candidate": _3, "is-a-celticsfan": _3, "is-a-chef": _3, "is-a-geek": _3, "is-a-knight": _3, "is-a-linux-user": _3, "is-a-patsfan": _3, "is-a-soxfan": _3, "is-found": _3, "is-lost": _3, "is-saved": _3, "is-very-bad": _3, "is-very-evil": _3, "is-very-good": _3, "is-very-nice": _3, "is-very-sweet": _3, "isa-geek": _3, "kicks-ass": _3, "misconfused": _3, "podzone": _3, "readmyblog": _3, "selfip": _3, "sellsyourhome": _3, "servebbs": _3, "serveftp": _3, "servegame": _3, "stuff-4-sale": _3, "webhop": _3, "accesscam": _3, "camdvr": _3, "freeddns": _3, "mywire": _3, "roxa": _3, "webredirect": _3, "twmail": _3, "eu": [2, { "al": _3, "asso": _3, "at": _3, "au": _3, "be": _3, "bg": _3, "ca": _3, "cd": _3, "ch": _3, "cn": _3, "cy": _3, "cz": _3, "de": _3, "dk": _3, "edu": _3, "ee": _3, "es": _3, "fi": _3, "fr": _3, "gr": _3, "hr": _3, "hu": _3, "ie": _3, "il": _3, "in": _3, "int": _3, "is": _3, "it": _3, "jp": _3, "kr": _3, "lt": _3, "lu": _3, "lv": _3, "me": _3, "mk": _3, "mt": _3, "my": _3, "net": _3, "ng": _3, "nl": _3, "no": _3, "nz": _3, "pl": _3, "pt": _3, "ro": _3, "ru": _3, "se": _3, "si": _3, "sk": _3, "tr": _3, "uk": _3, "us": _3 }], "fspages": _3, "fedorainfracloud": _3, "fedorapeople": _3, "fedoraproject": [0, { "cloud": _3, "os": _47, "stg": [0, { "os": _47 }] }], "freedesktop": _3, "hatenadiary": _3, "hepforge": _3, "in-dsl": _3, "in-vpn": _3, "js": _3, "barsy": _3, "mayfirst": _3, "routingthecloud": _3, "bmoattachments": _3, "cable-modem": _3, "collegefan": _3, "couchpotatofries": _3, "hopto": _3, "mlbfan": _3, "myftp": _3, "mysecuritycamera": _3, "nflfan": _3, "no-ip": _3, "read-books": _3, "ufcfan": _3, "zapto": _3, "dynserv": _3, "now-dns": _3, "is-local": _3, "httpbin": _3, "pubtls": _3, "jpn": _3, "my-firewall": _3, "myfirewall": _3, "spdns": _3, "small-web": _3, "dsmynas": _3, "familyds": _3, "teckids": _60, "tuxfamily": _3, "hk": _3, "us": _3, "toolforge": _3, "wmcloud": [2, { "beta": _3 }], "wmflabs": _3, "za": _3 }], "pa": [1, { "abo": _2, "ac": _2, "com": _2, "edu": _2, "gob": _2, "ing": _2, "med": _2, "net": _2, "nom": _2, "org": _2, "sld": _2 }], "pe": [1, { "com": _2, "edu": _2, "gob": _2, "mil": _2, "net": _2, "nom": _2, "org": _2 }], "pf": [1, { "com": _2, "edu": _2, "org": _2 }], "pg": _21, "ph": [1, { "com": _2, "edu": _2, "gov": _2, "i": _2, "mil": _2, "net": _2, "ngo": _2, "org": _2, "cloudns": _3 }], "pk": [1, { "ac": _2, "biz": _2, "com": _2, "edu": _2, "fam": _2, "gkp": _2, "gob": _2, "gog": _2, "gok": _2, "gop": _2, "gos": _2, "gov": _2, "net": _2, "org": _2, "web": _2 }], "pl": [1, { "com": _2, "net": _2, "org": _2, "agro": _2, "aid": _2, "atm": _2, "auto": _2, "biz": _2, "edu": _2, "gmina": _2, "gsm": _2, "info": _2, "mail": _2, "media": _2, "miasta": _2, "mil": _2, "nieruchomosci": _2, "nom": _2, "pc": _2, "powiat": _2, "priv": _2, "realestate": _2, "rel": _2, "sex": _2, "shop": _2, "sklep": _2, "sos": _2, "szkola": _2, "targi": _2, "tm": _2, "tourism": _2, "travel": _2, "turystyka": _2, "gov": [1, { "ap": _2, "griw": _2, "ic": _2, "is": _2, "kmpsp": _2, "konsulat": _2, "kppsp": _2, "kwp": _2, "kwpsp": _2, "mup": _2, "mw": _2, "oia": _2, "oirm": _2, "oke": _2, "oow": _2, "oschr": _2, "oum": _2, "pa": _2, "pinb": _2, "piw": _2, "po": _2, "pr": _2, "psp": _2, "psse": _2, "pup": _2, "rzgw": _2, "sa": _2, "sdn": _2, "sko": _2, "so": _2, "sr": _2, "starostwo": _2, "ug": _2, "ugim": _2, "um": _2, "umig": _2, "upow": _2, "uppo": _2, "us": _2, "uw": _2, "uzs": _2, "wif": _2, "wiih": _2, "winb": _2, "wios": _2, "witd": _2, "wiw": _2, "wkz": _2, "wsa": _2, "wskr": _2, "wsse": _2, "wuoz": _2, "wzmiuw": _2, "zp": _2, "zpisdn": _2 }], "augustow": _2, "babia-gora": _2, "bedzin": _2, "beskidy": _2, "bialowieza": _2, "bialystok": _2, "bielawa": _2, "bieszczady": _2, "boleslawiec": _2, "bydgoszcz": _2, "bytom": _2, "cieszyn": _2, "czeladz": _2, "czest": _2, "dlugoleka": _2, "elblag": _2, "elk": _2, "glogow": _2, "gniezno": _2, "gorlice": _2, "grajewo": _2, "ilawa": _2, "jaworzno": _2, "jelenia-gora": _2, "jgora": _2, "kalisz": _2, "karpacz": _2, "kartuzy": _2, "kaszuby": _2, "katowice": _2, "kazimierz-dolny": _2, "kepno": _2, "ketrzyn": _2, "klodzko": _2, "kobierzyce": _2, "kolobrzeg": _2, "konin": _2, "konskowola": _2, "kutno": _2, "lapy": _2, "lebork": _2, "legnica": _2, "lezajsk": _2, "limanowa": _2, "lomza": _2, "lowicz": _2, "lubin": _2, "lukow": _2, "malbork": _2, "malopolska": _2, "mazowsze": _2, "mazury": _2, "mielec": _2, "mielno": _2, "mragowo": _2, "naklo": _2, "nowaruda": _2, "nysa": _2, "olawa": _2, "olecko": _2, "olkusz": _2, "olsztyn": _2, "opoczno": _2, "opole": _2, "ostroda": _2, "ostroleka": _2, "ostrowiec": _2, "ostrowwlkp": _2, "pila": _2, "pisz": _2, "podhale": _2, "podlasie": _2, "polkowice": _2, "pomorskie": _2, "pomorze": _2, "prochowice": _2, "pruszkow": _2, "przeworsk": _2, "pulawy": _2, "radom": _2, "rawa-maz": _2, "rybnik": _2, "rzeszow": _2, "sanok": _2, "sejny": _2, "skoczow": _2, "slask": _2, "slupsk": _2, "sosnowiec": _2, "stalowa-wola": _2, "starachowice": _2, "stargard": _2, "suwalki": _2, "swidnica": _2, "swiebodzin": _2, "swinoujscie": _2, "szczecin": _2, "szczytno": _2, "tarnobrzeg": _2, "tgory": _2, "turek": _2, "tychy": _2, "ustka": _2, "walbrzych": _2, "warmia": _2, "warszawa": _2, "waw": _2, "wegrow": _2, "wielun": _2, "wlocl": _2, "wloclawek": _2, "wodzislaw": _2, "wolomin": _2, "wroclaw": _2, "zachpomor": _2, "zagan": _2, "zarow": _2, "zgora": _2, "zgorzelec": _2, "art": _3, "gliwice": _3, "krakow": _3, "poznan": _3, "wroc": _3, "zakopane": _3, "beep": _3, "ecommerce-shop": _3, "cfolks": _3, "dfirma": _3, "dkonto": _3, "you2": _3, "shoparena": _3, "homesklep": _3, "sdscloud": _3, "unicloud": _3, "lodz": _3, "pabianice": _3, "plock": _3, "sieradz": _3, "skierniewice": _3, "zgierz": _3, "krasnik": _3, "leczna": _3, "lubartow": _3, "lublin": _3, "poniatowa": _3, "swidnik": _3, "co": _3, "torun": _3, "simplesite": _3, "myspreadshop": _3, "gda": _3, "gdansk": _3, "gdynia": _3, "med": _3, "sopot": _3, "bielsko": _3 }], "pm": [1, { "own": _3, "name": _3 }], "pn": [1, { "co": _2, "edu": _2, "gov": _2, "net": _2, "org": _2 }], "post": _2, "pr": [1, { "biz": _2, "com": _2, "edu": _2, "gov": _2, "info": _2, "isla": _2, "name": _2, "net": _2, "org": _2, "pro": _2, "ac": _2, "est": _2, "prof": _2 }], "pro": [1, { "aaa": _2, "aca": _2, "acct": _2, "avocat": _2, "bar": _2, "cpa": _2, "eng": _2, "jur": _2, "law": _2, "med": _2, "recht": _2, "cloudns": _3, "keenetic": _3, "barsy": _3, "ngrok": _3 }], "ps": [1, { "com": _2, "edu": _2, "gov": _2, "net": _2, "org": _2, "plo": _2, "sec": _2 }], "pt": [1, { "com": _2, "edu": _2, "gov": _2, "int": _2, "net": _2, "nome": _2, "org": _2, "publ": _2, "123paginaweb": _3 }], "pw": [1, { "gov": _2, "cloudns": _3, "x443": _3 }], "py": [1, { "com": _2, "coop": _2, "edu": _2, "gov": _2, "mil": _2, "net": _2, "org": _2 }], "qa": [1, { "com": _2, "edu": _2, "gov": _2, "mil": _2, "name": _2, "net": _2, "org": _2, "sch": _2 }], "re": [1, { "asso": _2, "com": _2, "netlib": _3, "can": _3 }], "ro": [1, { "arts": _2, "com": _2, "firm": _2, "info": _2, "nom": _2, "nt": _2, "org": _2, "rec": _2, "store": _2, "tm": _2, "www": _2, "co": _3, "shop": _3, "barsy": _3 }], "rs": [1, { "ac": _2, "co": _2, "edu": _2, "gov": _2, "in": _2, "org": _2, "brendly": _20, "barsy": _3, "ox": _3 }], "ru": [1, { "ac": _3, "edu": _3, "gov": _3, "int": _3, "mil": _3, "eurodir": _3, "adygeya": _3, "bashkiria": _3, "bir": _3, "cbg": _3, "com": _3, "dagestan": _3, "grozny": _3, "kalmykia": _3, "kustanai": _3, "marine": _3, "mordovia": _3, "msk": _3, "mytis": _3, "nalchik": _3, "nov": _3, "pyatigorsk": _3, "spb": _3, "vladikavkaz": _3, "vladimir": _3, "na4u": _3, "mircloud": _3, "myjino": [2, { "hosting": _6, "landing": _6, "spectrum": _6, "vps": _6 }], "cldmail": [0, { "hb": _3 }], "mcdir": [2, { "vps": _3 }], "mcpre": _3, "net": _3, "org": _3, "pp": _3, "ras": _3 }], "rw": [1, { "ac": _2, "co": _2, "coop": _2, "gov": _2, "mil": _2, "net": _2, "org": _2 }], "sa": [1, { "com": _2, "edu": _2, "gov": _2, "med": _2, "net": _2, "org": _2, "pub": _2, "sch": _2 }], "sb": _4, "sc": _4, "sd": [1, { "com": _2, "edu": _2, "gov": _2, "info": _2, "med": _2, "net": _2, "org": _2, "tv": _2 }], "se": [1, { "a": _2, "ac": _2, "b": _2, "bd": _2, "brand": _2, "c": _2, "d": _2, "e": _2, "f": _2, "fh": _2, "fhsk": _2, "fhv": _2, "g": _2, "h": _2, "i": _2, "k": _2, "komforb": _2, "kommunalforbund": _2, "komvux": _2, "l": _2, "lanbib": _2, "m": _2, "n": _2, "naturbruksgymn": _2, "o": _2, "org": _2, "p": _2, "parti": _2, "pp": _2, "press": _2, "r": _2, "s": _2, "t": _2, "tm": _2, "u": _2, "w": _2, "x": _2, "y": _2, "z": _2, "com": _3, "iopsys": _3, "123minsida": _3, "itcouldbewor": _3, "myspreadshop": _3 }], "sg": [1, { "com": _2, "edu": _2, "gov": _2, "net": _2, "org": _2, "enscaled": _3 }], "sh": [1, { "com": _2, "gov": _2, "mil": _2, "net": _2, "org": _2, "hashbang": _3, "botda": _3, "lovable": _3, "platform": [0, { "ent": _3, "eu": _3, "us": _3 }], "teleport": _3, "now": _3 }], "si": [1, { "f5": _3, "gitapp": _3, "gitpage": _3 }], "sj": _2, "sk": [1, { "org": _2 }], "sl": _4, "sm": _2, "sn": [1, { "art": _2, "com": _2, "edu": _2, "gouv": _2, "org": _2, "univ": _2 }], "so": [1, { "com": _2, "edu": _2, "gov": _2, "me": _2, "net": _2, "org": _2, "surveys": _3 }], "sr": _2, "ss": [1, { "biz": _2, "co": _2, "com": _2, "edu": _2, "gov": _2, "me": _2, "net": _2, "org": _2, "sch": _2 }], "st": [1, { "co": _2, "com": _2, "consulado": _2, "edu": _2, "embaixada": _2, "mil": _2, "net": _2, "org": _2, "principe": _2, "saotome": _2, "store": _2, "helioho": _3, "cn": _6, "kirara": _3, "noho": _3 }], "su": [1, { "abkhazia": _3, "adygeya": _3, "aktyubinsk": _3, "arkhangelsk": _3, "armenia": _3, "ashgabad": _3, "azerbaijan": _3, "balashov": _3, "bashkiria": _3, "bryansk": _3, "bukhara": _3, "chimkent": _3, "dagestan": _3, "east-kazakhstan": _3, "exnet": _3, "georgia": _3, "grozny": _3, "ivanovo": _3, "jambyl": _3, "kalmykia": _3, "kaluga": _3, "karacol": _3, "karaganda": _3, "karelia": _3, "khakassia": _3, "krasnodar": _3, "kurgan": _3, "kustanai": _3, "lenug": _3, "mangyshlak": _3, "mordovia": _3, "msk": _3, "murmansk": _3, "nalchik": _3, "navoi": _3, "north-kazakhstan": _3, "nov": _3, "obninsk": _3, "penza": _3, "pokrovsk": _3, "sochi": _3, "spb": _3, "tashkent": _3, "termez": _3, "togliatti": _3, "troitsk": _3, "tselinograd": _3, "tula": _3, "tuva": _3, "vladikavkaz": _3, "vladimir": _3, "vologda": _3 }], "sv": [1, { "com": _2, "edu": _2, "gob": _2, "org": _2, "red": _2 }], "sx": _10, "sy": _5, "sz": [1, { "ac": _2, "co": _2, "org": _2 }], "tc": _2, "td": _2, "tel": _2, "tf": [1, { "sch": _3 }], "tg": _2, "th": [1, { "ac": _2, "co": _2, "go": _2, "in": _2, "mi": _2, "net": _2, "or": _2, "online": _3, "shop": _3 }], "tj": [1, { "ac": _2, "biz": _2, "co": _2, "com": _2, "edu": _2, "go": _2, "gov": _2, "int": _2, "mil": _2, "name": _2, "net": _2, "nic": _2, "org": _2, "test": _2, "web": _2 }], "tk": _2, "tl": _10, "tm": [1, { "co": _2, "com": _2, "edu": _2, "gov": _2, "mil": _2, "net": _2, "nom": _2, "org": _2 }], "tn": [1, { "com": _2, "ens": _2, "fin": _2, "gov": _2, "ind": _2, "info": _2, "intl": _2, "mincom": _2, "nat": _2, "net": _2, "org": _2, "perso": _2, "tourism": _2, "orangecloud": _3 }], "to": [1, { "611": _3, "com": _2, "edu": _2, "gov": _2, "mil": _2, "net": _2, "org": _2, "oya": _3, "x0": _3, "quickconnect": _30, "vpnplus": _3, "nett": _3 }], "tr": [1, { "av": _2, "bbs": _2, "bel": _2, "biz": _2, "com": _2, "dr": _2, "edu": _2, "gen": _2, "gov": _2, "info": _2, "k12": _2, "kep": _2, "mil": _2, "name": _2, "net": _2, "org": _2, "pol": _2, "tel": _2, "tsk": _2, "tv": _2, "web": _2, "nc": _10 }], "tt": [1, { "biz": _2, "co": _2, "com": _2, "edu": _2, "gov": _2, "info": _2, "mil": _2, "name": _2, "net": _2, "org": _2, "pro": _2 }], "tv": [1, { "better-than": _3, "dyndns": _3, "on-the-web": _3, "worse-than": _3, "from": _3, "sakura": _3 }], "tw": [1, { "club": _2, "com": [1, { "mymailer": _3 }], "ebiz": _2, "edu": _2, "game": _2, "gov": _2, "idv": _2, "mil": _2, "net": _2, "org": _2, "url": _3, "mydns": _3 }], "tz": [1, { "ac": _2, "co": _2, "go": _2, "hotel": _2, "info": _2, "me": _2, "mil": _2, "mobi": _2, "ne": _2, "or": _2, "sc": _2, "tv": _2 }], "ua": [1, { "com": _2, "edu": _2, "gov": _2, "in": _2, "net": _2, "org": _2, "cherkassy": _2, "cherkasy": _2, "chernigov": _2, "chernihiv": _2, "chernivtsi": _2, "chernovtsy": _2, "ck": _2, "cn": _2, "cr": _2, "crimea": _2, "cv": _2, "dn": _2, "dnepropetrovsk": _2, "dnipropetrovsk": _2, "donetsk": _2, "dp": _2, "if": _2, "ivano-frankivsk": _2, "kh": _2, "kharkiv": _2, "kharkov": _2, "kherson": _2, "khmelnitskiy": _2, "khmelnytskyi": _2, "kiev": _2, "kirovograd": _2, "km": _2, "kr": _2, "kropyvnytskyi": _2, "krym": _2, "ks": _2, "kv": _2, "kyiv": _2, "lg": _2, "lt": _2, "lugansk": _2, "luhansk": _2, "lutsk": _2, "lv": _2, "lviv": _2, "mk": _2, "mykolaiv": _2, "nikolaev": _2, "od": _2, "odesa": _2, "odessa": _2, "pl": _2, "poltava": _2, "rivne": _2, "rovno": _2, "rv": _2, "sb": _2, "sebastopol": _2, "sevastopol": _2, "sm": _2, "sumy": _2, "te": _2, "ternopil": _2, "uz": _2, "uzhgorod": _2, "uzhhorod": _2, "vinnica": _2, "vinnytsia": _2, "vn": _2, "volyn": _2, "yalta": _2, "zakarpattia": _2, "zaporizhzhe": _2, "zaporizhzhia": _2, "zhitomir": _2, "zhytomyr": _2, "zp": _2, "zt": _2, "cc": _3, "inf": _3, "ltd": _3, "cx": _3, "biz": _3, "co": _3, "pp": _3, "v": _3 }], "ug": [1, { "ac": _2, "co": _2, "com": _2, "edu": _2, "go": _2, "gov": _2, "mil": _2, "ne": _2, "or": _2, "org": _2, "sc": _2, "us": _2 }], "uk": [1, { "ac": _2, "co": [1, { "bytemark": [0, { "dh": _3, "vm": _3 }], "layershift": _50, "barsy": _3, "barsyonline": _3, "retrosnub": _59, "nh-serv": _3, "no-ip": _3, "adimo": _3, "myspreadshop": _3 }], "gov": [1, { "api": _3, "campaign": _3, "service": _3 }], "ltd": _2, "me": _2, "net": _2, "nhs": _2, "org": [1, { "glug": _3, "lug": _3, "lugs": _3, "affinitylottery": _3, "raffleentry": _3, "weeklylottery": _3 }], "plc": _2, "police": _2, "sch": _21, "conn": _3, "copro": _3, "hosp": _3, "independent-commission": _3, "independent-inquest": _3, "independent-inquiry": _3, "independent-panel": _3, "independent-review": _3, "public-inquiry": _3, "royal-commission": _3, "pymnt": _3, "barsy": _3, "nimsite": _3, "oraclegovcloudapps": _6 }], "us": [1, { "dni": _2, "isa": _2, "nsn": _2, "ak": _69, "al": _69, "ar": _69, "as": _69, "az": _69, "ca": _69, "co": _69, "ct": _69, "dc": _69, "de": _70, "fl": _69, "ga": _69, "gu": _69, "hi": _71, "ia": _69, "id": _69, "il": _69, "in": _69, "ks": _69, "ky": _69, "la": _69, "ma": [1, { "k12": [1, { "chtr": _2, "paroch": _2, "pvt": _2 }], "cc": _2, "lib": _2 }], "md": _69, "me": _69, "mi": [1, { "k12": _2, "cc": _2, "lib": _2, "ann-arbor": _2, "cog": _2, "dst": _2, "eaton": _2, "gen": _2, "mus": _2, "tec": _2, "washtenaw": _2 }], "mn": _69, "mo": _69, "ms": [1, { "k12": _2, "cc": _2 }], "mt": _69, "nc": _69, "nd": _71, "ne": _69, "nh": _69, "nj": _69, "nm": _69, "nv": _69, "ny": _69, "oh": _69, "ok": _69, "or": _69, "pa": _69, "pr": _69, "ri": _71, "sc": _69, "sd": _71, "tn": _69, "tx": _69, "ut": _69, "va": _69, "vi": _69, "vt": _69, "wa": [1, { "k12": _2, "cc": _2, "lib": _2, "aberdeen": _3, "bainbridge-isl": _3, "bellevue": _3, "bremerton": _3, "centralia": _3, "chehalis": _3, "forks": _3, "gig-harbor": _3, "hoquiam": _3, "keyport": _3, "kingston": _3, "olympia": _3, "port-angeles": _3, "port-ludlow": _3, "port-orchard": _3, "port-townsend": _3, "poulsbo": _3, "redmond": _3, "renton": _3, "sea": _3, "seattle": _3, "sequim": _3, "shelton": _3, "silverdale": _3, "yarrow-point": _3 }], "wi": _69, "wv": _70, "wy": _69, "cloudns": _3, "is-by": _3, "land-4-sale": _3, "stuff-4-sale": _3, "heliohost": _3, "enscaled": [0, { "phx": _3 }], "mircloud": _3, "azure-api": _3, "azurewebsites": _3, "ngo": _3, "golffan": _3, "noip": _3, "pointto": _3, "freeddns": _3, "srv": [2, { "gh": _3, "gl": _3 }], "servername": _3 }], "uy": [1, { "com": _2, "edu": _2, "gub": _2, "mil": _2, "net": _2, "org": _2, "gv": _3 }], "uz": [1, { "co": _2, "com": _2, "net": _2, "org": _2 }], "va": _2, "vc": [1, { "com": _2, "edu": _2, "gov": _2, "mil": _2, "net": _2, "org": _2, "gv": [2, { "d": _3 }], "0e": _6, "mydns": _3 }], "ve": [1, { "arts": _2, "bib": _2, "co": _2, "com": _2, "e12": _2, "edu": _2, "emprende": _2, "firm": _2, "gob": _2, "gov": _2, "ia": _2, "info": _2, "int": _2, "mil": _2, "net": _2, "nom": _2, "org": _2, "rar": _2, "rec": _2, "store": _2, "tec": _2, "web": _2 }], "vg": [1, { "edu": _2 }], "vi": [1, { "co": _2, "com": _2, "k12": _2, "net": _2, "org": _2 }], "vn": [1, { "ac": _2, "ai": _2, "biz": _2, "com": _2, "edu": _2, "gov": _2, "health": _2, "id": _2, "info": _2, "int": _2, "io": _2, "name": _2, "net": _2, "org": _2, "pro": _2, "angiang": _2, "bacgiang": _2, "backan": _2, "baclieu": _2, "bacninh": _2, "baria-vungtau": _2, "bentre": _2, "binhdinh": _2, "binhduong": _2, "binhphuoc": _2, "binhthuan": _2, "camau": _2, "cantho": _2, "caobang": _2, "daklak": _2, "daknong": _2, "danang": _2, "dienbien": _2, "dongnai": _2, "dongthap": _2, "gialai": _2, "hagiang": _2, "haiduong": _2, "haiphong": _2, "hanam": _2, "hanoi": _2, "hatinh": _2, "haugiang": _2, "hoabinh": _2, "hue": _2, "hungyen": _2, "khanhhoa": _2, "kiengiang": _2, "kontum": _2, "laichau": _2, "lamdong": _2, "langson": _2, "laocai": _2, "longan": _2, "namdinh": _2, "nghean": _2, "ninhbinh": _2, "ninhthuan": _2, "phutho": _2, "phuyen": _2, "quangbinh": _2, "quangnam": _2, "quangngai": _2, "quangninh": _2, "quangtri": _2, "soctrang": _2, "sonla": _2, "tayninh": _2, "thaibinh": _2, "thainguyen": _2, "thanhhoa": _2, "thanhphohochiminh": _2, "thuathienhue": _2, "tiengiang": _2, "travinh": _2, "tuyenquang": _2, "vinhlong": _2, "vinhphuc": _2, "yenbai": _2 }], "vu": _49, "wf": [1, { "biz": _3, "sch": _3 }], "ws": [1, { "com": _2, "edu": _2, "gov": _2, "net": _2, "org": _2, "advisor": _6, "cloud66": _3, "dyndns": _3, "mypets": _3 }], "yt": [1, { "org": _3 }], "xn--mgbaam7a8h": _2, "\u0627\u0645\u0627\u0631\u0627\u062A": _2, "xn--y9a3aq": _2, "\u0570\u0561\u0575": _2, "xn--54b7fta0cc": _2, "\u09AC\u09BE\u0982\u09B2\u09BE": _2, "xn--90ae": _2, "\u0431\u0433": _2, "xn--mgbcpq6gpa1a": _2, "\u0627\u0644\u0628\u062D\u0631\u064A\u0646": _2, "xn--90ais": _2, "\u0431\u0435\u043B": _2, "xn--fiqs8s": _2, "\u4E2D\u56FD": _2, "xn--fiqz9s": _2, "\u4E2D\u570B": _2, "xn--lgbbat1ad8j": _2, "\u0627\u0644\u062C\u0632\u0627\u0626\u0631": _2, "xn--wgbh1c": _2, "\u0645\u0635\u0631": _2, "xn--e1a4c": _2, "\u0435\u044E": _2, "xn--qxa6a": _2, "\u03B5\u03C5": _2, "xn--mgbah1a3hjkrd": _2, "\u0645\u0648\u0631\u064A\u062A\u0627\u0646\u064A\u0627": _2, "xn--node": _2, "\u10D2\u10D4": _2, "xn--qxam": _2, "\u03B5\u03BB": _2, "xn--j6w193g": [1, { "xn--gmqw5a": _2, "xn--55qx5d": _2, "xn--mxtq1m": _2, "xn--wcvs22d": _2, "xn--uc0atv": _2, "xn--od0alg": _2 }], "\u9999\u6E2F": [1, { "\u500B\u4EBA": _2, "\u516C\u53F8": _2, "\u653F\u5E9C": _2, "\u6559\u80B2": _2, "\u7D44\u7E54": _2, "\u7DB2\u7D61": _2 }], "xn--2scrj9c": _2, "\u0CAD\u0CBE\u0CB0\u0CA4": _2, "xn--3hcrj9c": _2, "\u0B2D\u0B3E\u0B30\u0B24": _2, "xn--45br5cyl": _2, "\u09AD\u09BE\u09F0\u09A4": _2, "xn--h2breg3eve": _2, "\u092D\u093E\u0930\u0924\u092E\u094D": _2, "xn--h2brj9c8c": _2, "\u092D\u093E\u0930\u094B\u0924": _2, "xn--mgbgu82a": _2, "\u0680\u0627\u0631\u062A": _2, "xn--rvc1e0am3e": _2, "\u0D2D\u0D3E\u0D30\u0D24\u0D02": _2, "xn--h2brj9c": _2, "\u092D\u093E\u0930\u0924": _2, "xn--mgbbh1a": _2, "\u0628\u0627\u0631\u062A": _2, "xn--mgbbh1a71e": _2, "\u0628\u06BE\u0627\u0631\u062A": _2, "xn--fpcrj9c3d": _2, "\u0C2D\u0C3E\u0C30\u0C24\u0C4D": _2, "xn--gecrj9c": _2, "\u0AAD\u0ABE\u0AB0\u0AA4": _2, "xn--s9brj9c": _2, "\u0A2D\u0A3E\u0A30\u0A24": _2, "xn--45brj9c": _2, "\u09AD\u09BE\u09B0\u09A4": _2, "xn--xkc2dl3a5ee0h": _2, "\u0B87\u0BA8\u0BCD\u0BA4\u0BBF\u0BAF\u0BBE": _2, "xn--mgba3a4f16a": _2, "\u0627\u06CC\u0631\u0627\u0646": _2, "xn--mgba3a4fra": _2, "\u0627\u064A\u0631\u0627\u0646": _2, "xn--mgbtx2b": _2, "\u0639\u0631\u0627\u0642": _2, "xn--mgbayh7gpa": _2, "\u0627\u0644\u0627\u0631\u062F\u0646": _2, "xn--3e0b707e": _2, "\uD55C\uAD6D": _2, "xn--80ao21a": _2, "\u049B\u0430\u0437": _2, "xn--q7ce6a": _2, "\u0EA5\u0EB2\u0EA7": _2, "xn--fzc2c9e2c": _2, "\u0DBD\u0D82\u0D9A\u0DCF": _2, "xn--xkc2al3hye2a": _2, "\u0B87\u0BB2\u0B99\u0BCD\u0B95\u0BC8": _2, "xn--mgbc0a9azcg": _2, "\u0627\u0644\u0645\u063A\u0631\u0628": _2, "xn--d1alf": _2, "\u043C\u043A\u0434": _2, "xn--l1acc": _2, "\u043C\u043E\u043D": _2, "xn--mix891f": _2, "\u6FB3\u9580": _2, "xn--mix082f": _2, "\u6FB3\u95E8": _2, "xn--mgbx4cd0ab": _2, "\u0645\u0644\u064A\u0633\u064A\u0627": _2, "xn--mgb9awbf": _2, "\u0639\u0645\u0627\u0646": _2, "xn--mgbai9azgqp6j": _2, "\u067E\u0627\u06A9\u0633\u062A\u0627\u0646": _2, "xn--mgbai9a5eva00b": _2, "\u067E\u0627\u0643\u0633\u062A\u0627\u0646": _2, "xn--ygbi2ammx": _2, "\u0641\u0644\u0633\u0637\u064A\u0646": _2, "xn--90a3ac": [1, { "xn--80au": _2, "xn--90azh": _2, "xn--d1at": _2, "xn--c1avg": _2, "xn--o1ac": _2, "xn--o1ach": _2 }], "\u0441\u0440\u0431": [1, { "\u0430\u043A": _2, "\u043E\u0431\u0440": _2, "\u043E\u0434": _2, "\u043E\u0440\u0433": _2, "\u043F\u0440": _2, "\u0443\u043F\u0440": _2 }], "xn--p1ai": _2, "\u0440\u0444": _2, "xn--wgbl6a": _2, "\u0642\u0637\u0631": _2, "xn--mgberp4a5d4ar": _2, "\u0627\u0644\u0633\u0639\u0648\u062F\u064A\u0629": _2, "xn--mgberp4a5d4a87g": _2, "\u0627\u0644\u0633\u0639\u0648\u062F\u06CC\u0629": _2, "xn--mgbqly7c0a67fbc": _2, "\u0627\u0644\u0633\u0639\u0648\u062F\u06CC\u06C3": _2, "xn--mgbqly7cvafr": _2, "\u0627\u0644\u0633\u0639\u0648\u062F\u064A\u0647": _2, "xn--mgbpl2fh": _2, "\u0633\u0648\u062F\u0627\u0646": _2, "xn--yfro4i67o": _2, "\u65B0\u52A0\u5761": _2, "xn--clchc0ea0b2g2a9gcd": _2, "\u0B9A\u0BBF\u0B99\u0BCD\u0B95\u0BAA\u0BCD\u0BAA\u0BC2\u0BB0\u0BCD": _2, "xn--ogbpf8fl": _2, "\u0633\u0648\u0631\u064A\u0629": _2, "xn--mgbtf8fl": _2, "\u0633\u0648\u0631\u064A\u0627": _2, "xn--o3cw4h": [1, { "xn--o3cyx2a": _2, "xn--12co0c3b4eva": _2, "xn--m3ch0j3a": _2, "xn--h3cuzk1di": _2, "xn--12c1fe0br": _2, "xn--12cfi8ixb8l": _2 }], "\u0E44\u0E17\u0E22": [1, { "\u0E17\u0E2B\u0E32\u0E23": _2, "\u0E18\u0E38\u0E23\u0E01\u0E34\u0E08": _2, "\u0E40\u0E19\u0E47\u0E15": _2, "\u0E23\u0E31\u0E10\u0E1A\u0E32\u0E25": _2, "\u0E28\u0E36\u0E01\u0E29\u0E32": _2, "\u0E2D\u0E07\u0E04\u0E4C\u0E01\u0E23": _2 }], "xn--pgbs0dh": _2, "\u062A\u0648\u0646\u0633": _2, "xn--kpry57d": _2, "\u53F0\u7063": _2, "xn--kprw13d": _2, "\u53F0\u6E7E": _2, "xn--nnx388a": _2, "\u81FA\u7063": _2, "xn--j1amh": _2, "\u0443\u043A\u0440": _2, "xn--mgb2ddes": _2, "\u0627\u0644\u064A\u0645\u0646": _2, "xxx": _2, "ye": _5, "za": [0, { "ac": _2, "agric": _2, "alt": _2, "co": _2, "edu": _2, "gov": _2, "grondar": _2, "law": _2, "mil": _2, "net": _2, "ngo": _2, "nic": _2, "nis": _2, "nom": _2, "org": _2, "school": _2, "tm": _2, "web": _2 }], "zm": [1, { "ac": _2, "biz": _2, "co": _2, "com": _2, "edu": _2, "gov": _2, "info": _2, "mil": _2, "net": _2, "org": _2, "sch": _2 }], "zw": [1, { "ac": _2, "co": _2, "gov": _2, "mil": _2, "org": _2 }], "aaa": _2, "aarp": _2, "abb": _2, "abbott": _2, "abbvie": _2, "abc": _2, "able": _2, "abogado": _2, "abudhabi": _2, "academy": [1, { "official": _3 }], "accenture": _2, "accountant": _2, "accountants": _2, "aco": _2, "actor": _2, "ads": _2, "adult": _2, "aeg": _2, "aetna": _2, "afl": _2, "africa": _2, "agakhan": _2, "agency": _2, "aig": _2, "airbus": _2, "airforce": _2, "airtel": _2, "akdn": _2, "alibaba": _2, "alipay": _2, "allfinanz": _2, "allstate": _2, "ally": _2, "alsace": _2, "alstom": _2, "amazon": _2, "americanexpress": _2, "americanfamily": _2, "amex": _2, "amfam": _2, "amica": _2, "amsterdam": _2, "analytics": _2, "android": _2, "anquan": _2, "anz": _2, "aol": _2, "apartments": _2, "app": [1, { "adaptable": _3, "aiven": _3, "claude": _3, "beget": _6, "brave": _7, "clerk": _3, "clerkstage": _3, "cloudflare": _3, "wnext": _3, "csb": [2, { "preview": _3 }], "convex": _3, "corespeed": _3, "deta": _3, "ondigitalocean": _3, "easypanel": _3, "encr": [2, { "frontend": _3 }], "evervault": _8, "expo": [2, { "on": _3, "staging": [2, { "on": _3 }] }], "edgecompute": _3, "on-fleek": _3, "flutterflow": _3, "sprites": _3, "e2b": _3, "framer": _3, "gadget": _3, "github": _3, "hosted": _6, "run": [0, { "*": _3, "mtls": _6 }], "web": _3, "hackclub": _3, "hasura": _3, "onhercules": _3, "botdash": _3, "shiptoday": _3, "leapcell": _3, "loginline": _3, "lovable": _3, "luyani": _3, "magicpatterns": _3, "medusajs": _3, "messerli": _3, "miren": _3, "mocha": _3, "netlify": _3, "ngrok": _3, "ngrok-free": _3, "developer": _6, "noop": _3, "northflank": _6, "pplx": _3, "upsun": _6, "railway": [0, { "up": _3 }], "replit": _9, "nyat": _3, "snowflake": [0, { "*": _3, "privatelink": _6 }], "streamlit": _3, "spawnbase": _3, "telebit": _3, "typedream": _3, "vercel": _3, "wal": _3, "wasmer": _3, "bookonline": _3, "windsurf": _3, "base44": _3, "zeabur": _3, "zerops": _6 }], "apple": [1, { "int": [2, { "cloud": [0, { "*": _3, "r": [0, { "*": _3, "ap-north-1": _6, "ap-south-1": _6, "ap-south-2": _6, "eu-central-1": _6, "eu-north-1": _6, "us-central-1": _6, "us-central-2": _6, "us-east-1": _6, "us-east-2": _6, "us-west-1": _6, "us-west-2": _6, "us-west-3": _6 }] }] }] }], "aquarelle": _2, "arab": _2, "aramco": _2, "archi": _2, "army": _2, "art": _2, "arte": _2, "asda": _2, "associates": _2, "athleta": _2, "attorney": _2, "auction": _2, "audi": _2, "audible": _2, "audio": _2, "auspost": _2, "author": _2, "auto": _2, "autos": _2, "aws": [1, { "on": [0, { "af-south-1": _11, "ap-east-1": _11, "ap-northeast-1": _11, "ap-northeast-2": _11, "ap-northeast-3": _11, "ap-south-1": _11, "ap-south-2": _12, "ap-southeast-1": _11, "ap-southeast-2": _11, "ap-southeast-3": _11, "ap-southeast-4": _12, "ap-southeast-5": _12, "ca-central-1": _11, "ca-west-1": _12, "eu-central-1": _11, "eu-central-2": _12, "eu-north-1": _11, "eu-south-1": _11, "eu-south-2": _12, "eu-west-1": _11, "eu-west-2": _11, "eu-west-3": _11, "il-central-1": _12, "me-central-1": _12, "me-south-1": _11, "sa-east-1": _11, "us-east-1": _11, "us-east-2": _11, "us-west-1": _11, "us-west-2": _11, "ap-southeast-7": _13, "mx-central-1": _13, "us-gov-east-1": _14, "us-gov-west-1": _14 }], "sagemaker": [0, { "ap-northeast-1": _16, "ap-northeast-2": _16, "ap-south-1": _16, "ap-southeast-1": _16, "ap-southeast-2": _16, "ca-central-1": _18, "eu-central-1": _16, "eu-west-1": _16, "eu-west-2": _16, "us-east-1": _18, "us-east-2": _18, "us-west-2": _18, "af-south-1": _15, "ap-east-1": _15, "ap-northeast-3": _15, "ap-south-2": _17, "ap-southeast-3": _15, "ap-southeast-4": _17, "ca-west-1": [0, { "notebook": _3, "notebook-fips": _3 }], "eu-central-2": _15, "eu-north-1": _15, "eu-south-1": _15, "eu-south-2": _15, "eu-west-3": _15, "il-central-1": _15, "me-central-1": _15, "me-south-1": _15, "sa-east-1": _15, "us-gov-east-1": _19, "us-gov-west-1": _19, "us-west-1": [0, { "notebook": _3, "notebook-fips": _3, "studio": _3 }], "experiments": _6 }], "repost": [0, { "private": _6 }] }], "axa": _2, "azure": _2, "baby": _2, "baidu": _2, "banamex": _2, "band": _2, "bank": _2, "bar": _2, "barcelona": _2, "barclaycard": _2, "barclays": _2, "barefoot": _2, "bargains": _2, "baseball": _2, "basketball": [1, { "aus": _3, "nz": _3 }], "bauhaus": _2, "bayern": _2, "bbc": _2, "bbt": _2, "bbva": _2, "bcg": _2, "bcn": _2, "beats": _2, "beauty": _2, "beer": _2, "berlin": _2, "best": _2, "bestbuy": _2, "bet": _2, "bharti": _2, "bible": _2, "bid": _2, "bike": _2, "bing": _2, "bingo": _2, "bio": _2, "black": _2, "blackfriday": _2, "blockbuster": _2, "blog": _2, "bloomberg": _2, "blue": _2, "bms": _2, "bmw": _2, "bnpparibas": _2, "boats": _2, "boehringer": _2, "bofa": _2, "bom": _2, "bond": _2, "boo": _2, "book": _2, "booking": _2, "bosch": _2, "bostik": _2, "boston": _2, "bot": _2, "boutique": _2, "box": _2, "bradesco": _2, "bridgestone": _2, "broadway": _2, "broker": _2, "brother": _2, "brussels": _2, "build": [1, { "shiptoday": _3, "v0": _3, "windsurf": _3 }], "builders": [1, { "cloudsite": _3 }], "business": _22, "buy": _2, "buzz": _2, "bzh": _2, "cab": _2, "cafe": _2, "cal": _2, "call": _2, "calvinklein": _2, "cam": _2, "camera": _2, "camp": [1, { "emf": [0, { "at": _3 }] }], "canon": _2, "capetown": _2, "capital": _2, "capitalone": _2, "car": _2, "caravan": _2, "cards": _2, "care": _2, "career": _2, "careers": _2, "cars": _2, "casa": [1, { "nabu": [0, { "ui": _3 }] }], "case": [1, { "sav": _3 }], "cash": _2, "casino": _2, "catering": _2, "catholic": _2, "cba": _2, "cbn": _2, "cbre": _2, "center": _2, "ceo": _2, "cern": _2, "cfa": _2, "cfd": _2, "chanel": _2, "channel": _2, "charity": _2, "chase": _2, "chat": _2, "cheap": _2, "chintai": _2, "christmas": _2, "chrome": _2, "church": _2, "cipriani": _2, "circle": _2, "cisco": _2, "citadel": _2, "citi": _2, "citic": _2, "city": _2, "claims": _2, "cleaning": _2, "click": _2, "clinic": _2, "clinique": _2, "clothing": _2, "cloud": [1, { "antagonist": _3, "begetcdn": _6, "convex": _24, "elementor": _3, "emergent": _3, "encoway": [0, { "eu": _3 }], "statics": _6, "ravendb": _3, "axarnet": [0, { "es-1": _3 }], "diadem": _3, "jelastic": [0, { "vip": _3 }], "jele": _3, "jenv-aruba": [0, { "aruba": [0, { "eur": [0, { "it1": _3 }] }], "it1": _3 }], "keliweb": [2, { "cs": _3 }], "oxa": [2, { "tn": _3, "uk": _3 }], "primetel": [2, { "uk": _3 }], "reclaim": [0, { "ca": _3, "uk": _3, "us": _3 }], "trendhosting": [0, { "ch": _3, "de": _3 }], "jote": _3, "jotelulu": _3, "k2": [0, { "elastic": _3, "ru-msk": _25, "ru-spb": _25, "s3": _3, "website": _3 }], "kuleuven": _3, "laravel": _3, "linkyard": _3, "magentosite": _6, "matlab": _3, "observablehq": _3, "perspecta": _3, "vapor": _3, "on-rancher": _6, "scw": [0, { "baremetal": [0, { "fr-par-1": _3, "fr-par-2": _3, "nl-ams-1": _3 }], "fr-par": [0, { "cockpit": _3, "ddl": _3, "dtwh": _3, "fnc": [2, { "functions": _3 }], "ifr": _3, "k8s": _26, "kafk": _3, "mgdb": _3, "rdb": _3, "s3": _3, "s3-website": _3, "scbl": _3, "whm": _3 }], "instances": [0, { "priv": _3, "pub": _3 }], "k8s": _3, "nl-ams": [0, { "cockpit": _3, "ddl": _3, "dtwh": _3, "ifr": _3, "k8s": _26, "kafk": _3, "mgdb": _3, "rdb": _3, "s3": _3, "s3-website": _3, "scbl": _3, "whm": _3 }], "pl-waw": [0, { "cockpit": _3, "ddl": _3, "dtwh": _3, "ifr": _3, "k8s": _26, "kafk": _3, "mgdb": _3, "rdb": _3, "s3": _3, "s3-website": _3, "scbl": _3 }], "scalebook": _3, "smartlabeling": _3 }], "servebolt": _3, "onstackit": [0, { "runs": _3 }], "trafficplex": _3, "unison-services": _3, "urown": _3, "voorloper": _3, "zap": _3 }], "club": [1, { "cloudns": _3, "jele": _3, "barsy": _3 }], "clubmed": _2, "coach": _2, "codes": [1, { "owo": _6 }], "coffee": _2, "college": _2, "cologne": _2, "commbank": _2, "community": [1, { "nog": _3, "ravendb": _3, "myforum": _3 }], "company": [1, { "mybox": _3 }], "compare": _2, "computer": _2, "comsec": _2, "condos": _2, "construction": _2, "consulting": _2, "contact": _2, "contractors": _2, "cooking": _2, "cool": [1, { "elementor": _3, "de": _3 }], "corsica": _2, "country": _2, "coupon": _2, "coupons": _2, "courses": _2, "cpa": _2, "credit": _2, "creditcard": _2, "creditunion": _2, "cricket": _2, "crown": _2, "crs": _2, "cruise": _2, "cruises": _2, "cuisinella": _2, "cymru": _2, "cyou": _2, "dad": _2, "dance": _2, "data": _2, "date": _2, "dating": _2, "datsun": _2, "day": _2, "dclk": _2, "dds": _2, "deal": _2, "dealer": _2, "deals": _2, "degree": _2, "delivery": _2, "dell": _2, "deloitte": _2, "delta": _2, "democrat": _2, "dental": _2, "dentist": _2, "desi": _2, "design": [1, { "graphic": _3, "bss": _3 }], "dev": [1, { "myaddr": _3, "panel": _3, "bearblog": _3, "brave": _7, "lcl": _6, "lclstage": _6, "stg": _6, "stgstage": _6, "pages": _3, "r2": _3, "workers": _3, "deno": _3, "deno-staging": _3, "deta": _3, "lp": [2, { "api": _3, "objects": _3 }], "evervault": _8, "payload": _3, "fly": _3, "githubpreview": _3, "gateway": _6, "grebedoc": _3, "botdash": _3, "inbrowser": _6, "is-a-good": _3, "iserv": _3, "leapcell": _3, "runcontainers": _3, "localcert": [0, { "user": _6 }], "loginline": _3, "barsy": _3, "mediatech": _3, "mocha-sandbox": _3, "modx": _3, "ngrok": _3, "ngrok-free": _3, "is-a-fullstack": _3, "is-cool": _3, "is-not-a": _3, "localplayer": _3, "xmit": _3, "platter-app": _3, "replit": [2, { "archer": _3, "bones": _3, "canary": _3, "global": _3, "hacker": _3, "id": _3, "janeway": _3, "kim": _3, "kira": _3, "kirk": _3, "odo": _3, "paris": _3, "picard": _3, "pike": _3, "prerelease": _3, "reed": _3, "riker": _3, "sisko": _3, "spock": _3, "staging": _3, "sulu": _3, "tarpit": _3, "teams": _3, "tucker": _3, "wesley": _3, "worf": _3 }], "crm": [0, { "aa": _6, "ab": _6, "ac": _6, "ad": _6, "ae": _6, "af": _6, "ci": _6, "d": _6, "pa": _6, "pb": _6, "pc": _6, "pd": _6, "pe": _6, "pf": _6, "w": _6, "wa": _6, "wb": _6, "wc": _6, "wd": _6, "we": _6, "wf": _6 }], "erp": _52, "vercel": _3, "vivenushop": _3, "webhare": _6, "hrsn": _3, "is-a": _3 }], "dhl": _2, "diamonds": _2, "diet": _2, "digital": _2, "direct": [1, { "libp2p": _3 }], "directory": _2, "discount": _2, "discover": _2, "dish": _2, "diy": [1, { "discourse": _3, "imagine": _3 }], "dnp": _2, "docs": _2, "doctor": _2, "dog": _2, "domains": _2, "dot": _2, "download": _2, "drive": _2, "dtv": _2, "dubai": _2, "dupont": _2, "durban": _2, "dvag": _2, "dvr": _2, "earth": _2, "eat": _2, "eco": _2, "edeka": _2, "education": _22, "email": [1, { "crisp": [0, { "on": _3 }], "intouch": _3, "tawk": _54, "tawkto": _54 }], "emerck": _2, "energy": _2, "engineer": _2, "engineering": _2, "enterprises": _2, "epson": _2, "equipment": _2, "ericsson": _2, "erni": _2, "esq": _2, "estate": [1, { "compute": _6 }], "eurovision": _2, "eus": [1, { "party": _55 }], "events": [1, { "koobin": _3, "co": _3 }], "exchange": _2, "expert": _2, "exposed": _2, "express": _2, "extraspace": _2, "fage": _2, "fail": _2, "fairwinds": _2, "faith": _2, "family": _2, "fan": _2, "fans": _2, "farm": [1, { "storj": _3 }], "farmers": _2, "fashion": _2, "fast": _2, "fedex": _2, "feedback": _2, "ferrari": _2, "ferrero": _2, "fidelity": _2, "fido": _2, "film": _2, "final": _2, "finance": _2, "financial": _22, "fire": _2, "firestone": _2, "firmdale": _2, "fish": _2, "fishing": _2, "fit": _2, "fitness": _2, "flickr": _2, "flights": _2, "flir": _2, "florist": _2, "flowers": _2, "fly": _2, "foo": _2, "food": _2, "football": _2, "ford": _2, "forex": _2, "forsale": _2, "forum": _2, "foundation": _2, "fox": _2, "free": _2, "fresenius": _2, "frl": _2, "frogans": _2, "frontier": _2, "ftr": _2, "fujitsu": _2, "fun": [1, { "ms": _3, "vicp": _3, "yicp": _3, "zicp": _3 }], "fund": _2, "furniture": _2, "futbol": _2, "fyi": _2, "gal": _2, "gallery": _2, "gallo": _2, "gallup": _2, "game": _2, "games": [1, { "pley": _3, "sheezy": _3 }], "gap": _2, "garden": _2, "gay": [1, { "pages": _3 }], "gbiz": _2, "gdn": [1, { "cnpy": _3 }], "gea": _2, "gent": _2, "genting": _2, "george": _2, "ggee": _2, "gift": _2, "gifts": _2, "gives": _2, "giving": _2, "glass": _2, "gle": _2, "global": [1, { "appwrite": _3 }], "globo": _2, "gmail": _2, "gmbh": _2, "gmo": _2, "gmx": _2, "godaddy": _2, "gold": _2, "goldpoint": _2, "golf": _2, "goodyear": _2, "goog": [1, { "cloud": _3, "translate": _3, "usercontent": _6 }], "google": _2, "gop": _2, "got": _2, "grainger": _2, "graphics": _2, "gratis": _2, "green": _2, "gripe": _2, "grocery": _2, "group": [1, { "discourse": _3 }], "gucci": _2, "guge": _2, "guide": _2, "guitars": _2, "guru": _2, "hair": _2, "hamburg": _2, "hangout": _2, "haus": _2, "hbo": _2, "hdfc": _2, "hdfcbank": _2, "health": [1, { "hra": _3 }], "healthcare": _2, "help": _2, "helsinki": _2, "here": _2, "hermes": _2, "hiphop": _2, "hisamitsu": _2, "hitachi": _2, "hiv": _2, "hkt": _2, "hockey": _2, "holdings": _2, "holiday": _2, "homedepot": _2, "homegoods": _2, "homes": _2, "homesense": _2, "honda": _2, "horse": _2, "hospital": _2, "host": [1, { "cloudaccess": _3, "freesite": _3, "easypanel": _3, "emergent": _3, "fastvps": _3, "myfast": _3, "gadget": _3, "tempurl": _3, "wpmudev": _3, "iserv": _3, "jele": _3, "mircloud": _3, "bolt": _3, "wp2": _3, "half": _3 }], "hosting": [1, { "opencraft": _3 }], "hot": _2, "hotel": _2, "hotels": _2, "hotmail": _2, "house": _2, "how": _2, "hsbc": _2, "hughes": _2, "hyatt": _2, "hyundai": _2, "ibm": _2, "icbc": _2, "ice": _2, "icu": _2, "ieee": _2, "ifm": _2, "ikano": _2, "imamat": _2, "imdb": _2, "immo": _2, "immobilien": _2, "inc": _2, "industries": _2, "infiniti": _2, "ing": _2, "ink": _2, "institute": _2, "insurance": _2, "insure": _2, "international": _2, "intuit": _2, "investments": _2, "ipiranga": _2, "irish": _2, "ismaili": _2, "ist": _2, "istanbul": _2, "itau": _2, "itv": _2, "jaguar": _2, "java": _2, "jcb": _2, "jeep": _2, "jetzt": _2, "jewelry": _2, "jio": _2, "jll": _2, "jmp": _2, "jnj": _2, "joburg": _2, "jot": _2, "joy": _2, "jpmorgan": _2, "jprs": _2, "juegos": _2, "juniper": _2, "kaufen": _2, "kddi": _2, "kerryhotels": _2, "kerryproperties": _2, "kfh": _2, "kia": _2, "kids": _2, "kim": _2, "kindle": _2, "kitchen": _2, "kiwi": _2, "koeln": _2, "komatsu": _2, "kosher": _2, "kpmg": _2, "kpn": _2, "krd": [1, { "co": _3, "edu": _3 }], "kred": _2, "kuokgroup": _2, "kyoto": _2, "lacaixa": _2, "lamborghini": _2, "lamer": _2, "land": _2, "landrover": _2, "lanxess": _2, "lasalle": _2, "lat": _2, "latino": _2, "latrobe": _2, "law": _2, "lawyer": _2, "lds": _2, "lease": _2, "leclerc": _2, "lefrak": _2, "legal": _2, "lego": _2, "lexus": _2, "lgbt": _2, "lidl": _2, "life": _2, "lifeinsurance": _2, "lifestyle": _2, "lighting": _2, "like": _2, "lilly": _2, "limited": _2, "limo": _2, "lincoln": _2, "link": [1, { "myfritz": _3, "cyon": _3, "joinmc": _3, "dweb": _6, "inbrowser": _6, "keenetic": _3, "nftstorage": _62, "mypep": _3, "storacha": _62, "w3s": _62 }], "live": [1, { "aem": _3, "hlx": _3, "ewp": _6 }], "living": _2, "llc": _2, "llp": _2, "loan": _2, "loans": _2, "locker": _2, "locus": _2, "lol": [1, { "omg": _3 }], "london": _2, "lotte": _2, "lotto": _2, "love": _2, "lpl": _2, "lplfinancial": _2, "ltd": _2, "ltda": _2, "lundbeck": _2, "luxe": _2, "luxury": _2, "madrid": _2, "maif": _2, "maison": _2, "makeup": _2, "man": _2, "management": _2, "mango": _2, "map": _2, "market": _2, "marketing": _2, "markets": _2, "marriott": _2, "marshalls": _2, "mattel": _2, "mba": _2, "mckinsey": _2, "med": _2, "media": _63, "meet": _2, "melbourne": _2, "meme": _2, "memorial": _2, "men": _2, "menu": [1, { "barsy": _3, "barsyonline": _3 }], "merck": _2, "merckmsd": _2, "miami": _2, "microsoft": _2, "mini": _2, "mint": _2, "mit": _2, "mitsubishi": _2, "mlb": _2, "mls": _2, "mma": _2, "mobile": _2, "moda": _2, "moe": _2, "moi": _2, "mom": _2, "monash": _2, "money": _2, "monster": _2, "mormon": _2, "mortgage": _2, "moscow": _2, "moto": _2, "motorcycles": _2, "mov": _2, "movie": _2, "msd": _2, "mtn": _2, "mtr": _2, "music": _2, "nab": _2, "nagoya": _2, "navy": _2, "nba": _2, "nec": _2, "netbank": _2, "netflix": _2, "network": [1, { "aem": _3, "alces": _6, "appwrite": _3, "co": _3, "arvo": _3, "azimuth": _3, "tlon": _3 }], "neustar": _2, "new": _2, "news": [1, { "noticeable": _3 }], "next": _2, "nextdirect": _2, "nexus": _2, "nfl": _2, "ngo": _2, "nhk": _2, "nico": _2, "nike": _2, "nikon": _2, "ninja": _2, "nissan": _2, "nissay": _2, "nokia": _2, "norton": _2, "now": _2, "nowruz": _2, "nowtv": _2, "nra": _2, "nrw": _2, "ntt": _2, "nyc": _2, "obi": _2, "observer": _2, "office": _2, "okinawa": _2, "olayan": _2, "olayangroup": _2, "ollo": _2, "omega": _2, "one": [1, { "kin": _6, "service": _3, "website": _3 }], "ong": _2, "onl": _2, "online": [1, { "eero": _3, "eero-stage": _3, "websitebuilder": _3, "leapcell": _3, "barsy": _3 }], "ooo": _2, "open": _2, "oracle": _2, "orange": [1, { "tech": _3 }], "organic": _2, "origins": _2, "osaka": _2, "otsuka": _2, "ott": _2, "ovh": [1, { "nerdpol": _3 }], "page": [1, { "aem": _3, "hlx": _3, "codeberg": _3, "deuxfleurs": _3, "mybox": _3, "heyflow": _3, "prvcy": _3, "rocky": _3, "statichost": _3, "pdns": _3, "plesk": _3 }], "panasonic": _2, "paris": _2, "pars": _2, "partners": _2, "parts": _2, "party": _2, "pay": _2, "pccw": _2, "pet": _2, "pfizer": _2, "pharmacy": _2, "phd": _2, "philips": _2, "phone": _2, "photo": _2, "photography": _2, "photos": _63, "physio": _2, "pics": _2, "pictet": _2, "pictures": [1, { "1337": _3 }], "pid": _2, "pin": _2, "ping": _2, "pink": _2, "pioneer": _2, "pizza": [1, { "ngrok": _3 }], "place": _22, "play": _2, "playstation": _2, "plumbing": _2, "plus": [1, { "playit": [2, { "at": _6, "with": _3 }] }], "pnc": _2, "pohl": _2, "poker": _2, "politie": _2, "porn": _2, "praxi": _2, "press": _2, "prime": _2, "prod": _2, "productions": _2, "prof": _2, "progressive": _2, "promo": _2, "properties": _2, "property": _2, "protection": _2, "pru": _2, "prudential": _2, "pub": [1, { "id": _6, "kin": _6, "barsy": _3 }], "pwc": _2, "qpon": _2, "quebec": _2, "quest": _2, "racing": _2, "radio": _2, "read": _2, "realestate": _2, "realtor": _2, "realty": _2, "recipes": _2, "red": _2, "redumbrella": _2, "rehab": _2, "reise": _2, "reisen": _2, "reit": _2, "reliance": _2, "ren": _2, "rent": _2, "rentals": _2, "repair": _2, "report": _2, "republican": _2, "rest": _2, "restaurant": _2, "review": _2, "reviews": [1, { "aem": _3 }], "rexroth": _2, "rich": _2, "richardli": _2, "ricoh": _2, "ril": _2, "rio": _2, "rip": [1, { "clan": _3 }], "rocks": [1, { "myddns": _3, "stackit": _3, "lima-city": _3, "webspace": _3 }], "rodeo": _2, "rogers": _2, "room": _2, "rsvp": _2, "rugby": _2, "ruhr": _2, "run": [1, { "appwrite": _6, "canva": _3, "development": _3, "ravendb": _3, "liara": [2, { "iran": _3 }], "lovable": _3, "needle": _3, "build": _6, "code": _6, "database": _6, "migration": _6, "onporter": _3, "repl": _3, "stackit": _3, "val": _52, "vercel": _3, "wix": _3 }], "rwe": _2, "ryukyu": _2, "saarland": _2, "safe": _2, "safety": _2, "sakura": _2, "sale": _2, "salon": _2, "samsclub": _2, "samsung": _2, "sandvik": _2, "sandvikcoromant": _2, "sanofi": _2, "sap": _2, "sarl": _2, "sas": _2, "save": _2, "saxo": _2, "sbi": _2, "sbs": _2, "scb": _2, "schaeffler": _2, "schmidt": _2, "scholarships": _2, "school": _2, "schule": _2, "schwarz": _2, "science": _2, "scot": [1, { "co": _3, "me": _3, "org": _3, "gov": [2, { "service": _3 }] }], "search": _2, "seat": _2, "secure": _2, "security": _2, "seek": _2, "select": _2, "sener": _2, "services": [1, { "loginline": _3 }], "seven": _2, "sew": _2, "sex": _2, "sexy": _2, "sfr": _2, "shangrila": _2, "sharp": _2, "shell": _2, "shia": _2, "shiksha": _2, "shoes": _2, "shop": [1, { "base": _3, "hoplix": _3, "barsy": _3, "barsyonline": _3, "shopware": _3 }], "shopping": _2, "shouji": _2, "show": [1, { "ms": _3 }], "silk": _2, "sina": _2, "singles": _2, "site": [1, { "square": _3, "canva": _27, "cloudera": _6, "convex": _24, "cyon": _3, "piebox": _3, "caffeine": _3, "fastvps": _3, "figma": _3, "figma-gov": _3, "preview": _3, "heyflow": _3, "jele": _3, "jouwweb": _3, "loginline": _3, "barsy": _3, "co": _3, "notion": _3, "omniwe": _3, "opensocial": _3, "madethis": _3, "support": _3, "platformsh": _6, "tst": _6, "byen": _3, "sol": _3, "srht": _3, "novecore": _3, "cpanel": _3, "wpsquared": _3, "sourcecraft": _3 }], "ski": _2, "skin": _2, "sky": _2, "skype": _2, "sling": _2, "smart": _2, "smile": _2, "sncf": _2, "soccer": _2, "social": _2, "softbank": _2, "software": _2, "sohu": _2, "solar": _2, "solutions": _2, "song": _2, "sony": _2, "soy": _2, "spa": _2, "space": [1, { "deployagent": _3, "myfast": _3, "heiyu": _3, "hf": [2, { "static": _3 }], "app-ionos": _3, "project": _3, "uber": _3, "xs4all": _3 }], "sport": _2, "spot": _2, "srl": _2, "stada": _2, "staples": _2, "star": _2, "statebank": _2, "statefarm": _2, "stc": _2, "stcgroup": _2, "stockholm": _2, "storage": _2, "store": [1, { "barsy": _3, "sellfy": _3, "shopware": _3, "storebase": _3 }], "stream": _2, "studio": _2, "study": _2, "style": _2, "sucks": _2, "supplies": _2, "supply": _2, "support": [1, { "barsy": _3 }], "surf": _2, "surgery": _2, "suzuki": _2, "swatch": _2, "swiss": _2, "sydney": _2, "systems": [1, { "knightpoint": _3, "miren": _3 }], "tab": _2, "taipei": _2, "talk": _2, "taobao": _2, "target": _2, "tatamotors": _2, "tatar": _2, "tattoo": _2, "tax": _2, "taxi": _2, "tci": _2, "tdk": _2, "team": [1, { "discourse": _3, "jelastic": _3 }], "tech": [1, { "cleverapps": _3 }], "technology": _22, "temasek": _2, "tennis": _2, "teva": _2, "thd": _2, "theater": _2, "theatre": _2, "tiaa": _2, "tickets": _2, "tienda": _2, "tips": _2, "tires": _2, "tirol": _2, "tjmaxx": _2, "tjx": _2, "tkmaxx": _2, "tmall": _2, "today": [1, { "prequalifyme": _3 }], "tokyo": _2, "tools": [1, { "addr": _51, "myaddr": _3 }], "top": [1, { "ntdll": _3, "wadl": _6 }], "toray": _2, "toshiba": _2, "total": _2, "tours": _2, "town": _2, "toyota": _2, "toys": _2, "trade": _2, "trading": _2, "training": _2, "travel": _2, "travelers": _2, "travelersinsurance": _2, "trust": _2, "trv": _2, "tube": _2, "tui": _2, "tunes": _2, "tushu": _2, "tvs": _2, "ubank": _2, "ubs": _2, "unicom": _2, "university": _2, "uno": _2, "uol": _2, "ups": _2, "vacations": _2, "vana": _2, "vanguard": _2, "vegas": _2, "ventures": _2, "verisign": _2, "versicherung": _2, "vet": _2, "viajes": _2, "video": _2, "vig": _2, "viking": _2, "villas": _2, "vin": _2, "vip": [1, { "hidns": _3 }], "virgin": _2, "visa": _2, "vision": _2, "viva": _2, "vivo": _2, "vlaanderen": _2, "vodka": _2, "volvo": _2, "vote": _2, "voting": _2, "voto": _2, "voyage": _2, "wales": _2, "walmart": _2, "walter": _2, "wang": _2, "wanggou": _2, "watch": _2, "watches": _2, "weather": _2, "weatherchannel": _2, "webcam": _2, "weber": _2, "website": _63, "wed": _2, "wedding": _2, "weibo": _2, "weir": _2, "whoswho": _2, "wien": _2, "wiki": _63, "williamhill": _2, "win": _2, "windows": _2, "wine": _2, "winners": _2, "wme": _2, "woodside": _2, "work": [1, { "imagine-proxy": _3 }], "works": _2, "world": _2, "wow": _2, "wtc": _2, "wtf": _2, "xbox": _2, "xerox": _2, "xihuan": _2, "xin": _2, "xn--11b4c3d": _2, "\u0915\u0949\u092E": _2, "xn--1ck2e1b": _2, "\u30BB\u30FC\u30EB": _2, "xn--1qqw23a": _2, "\u4F5B\u5C71": _2, "xn--30rr7y": _2, "\u6148\u5584": _2, "xn--3bst00m": _2, "\u96C6\u56E2": _2, "xn--3ds443g": _2, "\u5728\u7EBF": _2, "xn--3pxu8k": _2, "\u70B9\u770B": _2, "xn--42c2d9a": _2, "\u0E04\u0E2D\u0E21": _2, "xn--45q11c": _2, "\u516B\u5366": _2, "xn--4gbrim": _2, "\u0645\u0648\u0642\u0639": _2, "xn--55qw42g": _2, "\u516C\u76CA": _2, "xn--55qx5d": _2, "\u516C\u53F8": _2, "xn--5su34j936bgsg": _2, "\u9999\u683C\u91CC\u62C9": _2, "xn--5tzm5g": _2, "\u7F51\u7AD9": _2, "xn--6frz82g": _2, "\u79FB\u52A8": _2, "xn--6qq986b3xl": _2, "\u6211\u7231\u4F60": _2, "xn--80adxhks": _2, "\u043C\u043E\u0441\u043A\u0432\u0430": _2, "xn--80aqecdr1a": _2, "\u043A\u0430\u0442\u043E\u043B\u0438\u043A": _2, "xn--80asehdb": _2, "\u043E\u043D\u043B\u0430\u0439\u043D": _2, "xn--80aswg": _2, "\u0441\u0430\u0439\u0442": _2, "xn--8y0a063a": _2, "\u8054\u901A": _2, "xn--9dbq2a": _2, "\u05E7\u05D5\u05DD": _2, "xn--9et52u": _2, "\u65F6\u5C1A": _2, "xn--9krt00a": _2, "\u5FAE\u535A": _2, "xn--b4w605ferd": _2, "\u6DE1\u9A6C\u9521": _2, "xn--bck1b9a5dre4c": _2, "\u30D5\u30A1\u30C3\u30B7\u30E7\u30F3": _2, "xn--c1avg": _2, "\u043E\u0440\u0433": _2, "xn--c2br7g": _2, "\u0928\u0947\u091F": _2, "xn--cck2b3b": _2, "\u30B9\u30C8\u30A2": _2, "xn--cckwcxetd": _2, "\u30A2\u30DE\u30BE\u30F3": _2, "xn--cg4bki": _2, "\uC0BC\uC131": _2, "xn--czr694b": _2, "\u5546\u6807": _2, "xn--czrs0t": _2, "\u5546\u5E97": _2, "xn--czru2d": _2, "\u5546\u57CE": _2, "xn--d1acj3b": _2, "\u0434\u0435\u0442\u0438": _2, "xn--eckvdtc9d": _2, "\u30DD\u30A4\u30F3\u30C8": _2, "xn--efvy88h": _2, "\u65B0\u95FB": _2, "xn--fct429k": _2, "\u5BB6\u96FB": _2, "xn--fhbei": _2, "\u0643\u0648\u0645": _2, "xn--fiq228c5hs": _2, "\u4E2D\u6587\u7F51": _2, "xn--fiq64b": _2, "\u4E2D\u4FE1": _2, "xn--fjq720a": _2, "\u5A31\u4E50": _2, "xn--flw351e": _2, "\u8C37\u6B4C": _2, "xn--fzys8d69uvgm": _2, "\u96FB\u8A0A\u76C8\u79D1": _2, "xn--g2xx48c": _2, "\u8D2D\u7269": _2, "xn--gckr3f0f": _2, "\u30AF\u30E9\u30A6\u30C9": _2, "xn--gk3at1e": _2, "\u901A\u8CA9": _2, "xn--hxt814e": _2, "\u7F51\u5E97": _2, "xn--i1b6b1a6a2e": _2, "\u0938\u0902\u0917\u0920\u0928": _2, "xn--imr513n": _2, "\u9910\u5385": _2, "xn--io0a7i": _2, "\u7F51\u7EDC": _2, "xn--j1aef": _2, "\u043A\u043E\u043C": _2, "xn--jlq480n2rg": _2, "\u4E9A\u9A6C\u900A": _2, "xn--jvr189m": _2, "\u98DF\u54C1": _2, "xn--kcrx77d1x4a": _2, "\u98DE\u5229\u6D66": _2, "xn--kput3i": _2, "\u624B\u673A": _2, "xn--mgba3a3ejt": _2, "\u0627\u0631\u0627\u0645\u0643\u0648": _2, "xn--mgba7c0bbn0a": _2, "\u0627\u0644\u0639\u0644\u064A\u0627\u0646": _2, "xn--mgbab2bd": _2, "\u0628\u0627\u0632\u0627\u0631": _2, "xn--mgbca7dzdo": _2, "\u0627\u0628\u0648\u0638\u0628\u064A": _2, "xn--mgbi4ecexp": _2, "\u0643\u0627\u062B\u0648\u0644\u064A\u0643": _2, "xn--mgbt3dhd": _2, "\u0647\u0645\u0631\u0627\u0647": _2, "xn--mk1bu44c": _2, "\uB2F7\uCEF4": _2, "xn--mxtq1m": _2, "\u653F\u5E9C": _2, "xn--ngbc5azd": _2, "\u0634\u0628\u0643\u0629": _2, "xn--ngbe9e0a": _2, "\u0628\u064A\u062A\u0643": _2, "xn--ngbrx": _2, "\u0639\u0631\u0628": _2, "xn--nqv7f": _2, "\u673A\u6784": _2, "xn--nqv7fs00ema": _2, "\u7EC4\u7EC7\u673A\u6784": _2, "xn--nyqy26a": _2, "\u5065\u5EB7": _2, "xn--otu796d": _2, "\u62DB\u8058": _2, "xn--p1acf": [1, { "xn--90amc": _3, "xn--j1aef": _3, "xn--j1ael8b": _3, "xn--h1ahn": _3, "xn--j1adp": _3, "xn--c1avg": _3, "xn--80aaa0cvac": _3, "xn--h1aliz": _3, "xn--90a1af": _3, "xn--41a": _3 }], "\u0440\u0443\u0441": [1, { "\u0431\u0438\u0437": _3, "\u043A\u043E\u043C": _3, "\u043A\u0440\u044B\u043C": _3, "\u043C\u0438\u0440": _3, "\u043C\u0441\u043A": _3, "\u043E\u0440\u0433": _3, "\u0441\u0430\u043C\u0430\u0440\u0430": _3, "\u0441\u043E\u0447\u0438": _3, "\u0441\u043F\u0431": _3, "\u044F": _3 }], "xn--pssy2u": _2, "\u5927\u62FF": _2, "xn--q9jyb4c": _2, "\u307F\u3093\u306A": _2, "xn--qcka1pmc": _2, "\u30B0\u30FC\u30B0\u30EB": _2, "xn--rhqv96g": _2, "\u4E16\u754C": _2, "xn--rovu88b": _2, "\u66F8\u7C4D": _2, "xn--ses554g": _2, "\u7F51\u5740": _2, "xn--t60b56a": _2, "\uB2F7\uB137": _2, "xn--tckwe": _2, "\u30B3\u30E0": _2, "xn--tiq49xqyj": _2, "\u5929\u4E3B\u6559": _2, "xn--unup4y": _2, "\u6E38\u620F": _2, "xn--vermgensberater-ctb": _2, "verm\xF6gensberater": _2, "xn--vermgensberatung-pwb": _2, "verm\xF6gensberatung": _2, "xn--vhquv": _2, "\u4F01\u4E1A": _2, "xn--vuq861b": _2, "\u4FE1\u606F": _2, "xn--w4r85el8fhu5dnra": _2, "\u5609\u91CC\u5927\u9152\u5E97": _2, "xn--w4rs40l": _2, "\u5609\u91CC": _2, "xn--xhq521b": _2, "\u5E7F\u4E1C": _2, "xn--zfr164b": _2, "\u653F\u52A1": _2, "xyz": [1, { "opentunnel": _3, "caffeine": _3, "exe": _3, "botdash": _3, "telebit": _6 }], "yachts": _2, "yahoo": _2, "yamaxun": _2, "yandex": _2, "yodobashi": _2, "yoga": _2, "yokohama": _2, "you": _2, "youtube": _2, "yun": _2, "zappos": _2, "zara": _2, "zero": _2, "zip": _2, "zone": [1, { "stackit": _3, "lima": _3, "triton": _6 }], "zuerich": _2 }];
      return rules2;
    })();
    function lookupInTrie(parts, trie, index, allowedMask) {
      let result = null;
      let node = trie;
      while (node !== void 0) {
        if ((node[0] & allowedMask) !== 0) {
          result = {
            index: index + 1,
            isIcann: (node[0] & 1) !== 0,
            isPrivate: (node[0] & 2) !== 0
          };
        }
        if (index === -1) {
          break;
        }
        const succ = node[1];
        node = Object.prototype.hasOwnProperty.call(succ, parts[index]) ? succ[parts[index]] : succ["*"];
        index -= 1;
      }
      return result;
    }
    function suffixLookup(hostname, options, out) {
      var _a2;
      if (fastPathLookup(hostname, options, out)) {
        return;
      }
      const hostnameParts = hostname.split(".");
      const allowedMask = (options.allowPrivateDomains ? 2 : 0) | (options.allowIcannDomains ? 1 : 0);
      const exceptionMatch = lookupInTrie(hostnameParts, exceptions, hostnameParts.length - 1, allowedMask);
      if (exceptionMatch !== null) {
        out.isIcann = exceptionMatch.isIcann;
        out.isPrivate = exceptionMatch.isPrivate;
        out.publicSuffix = hostnameParts.slice(exceptionMatch.index + 1).join(".");
        return;
      }
      const rulesMatch = lookupInTrie(hostnameParts, rules, hostnameParts.length - 1, allowedMask);
      if (rulesMatch !== null) {
        out.isIcann = rulesMatch.isIcann;
        out.isPrivate = rulesMatch.isPrivate;
        out.publicSuffix = hostnameParts.slice(rulesMatch.index).join(".");
        return;
      }
      out.isIcann = false;
      out.isPrivate = false;
      out.publicSuffix = (_a2 = hostnameParts[hostnameParts.length - 1]) !== null && _a2 !== void 0 ? _a2 : null;
    }
    var RESULT = getEmptyResult();
    function parse2(url, options = {}) {
      return parseImpl(url, 5, suffixLookup, options, getEmptyResult());
    }
    function getHostname(url, options = {}) {
      resetResult(RESULT);
      return parseImpl(url, 0, suffixLookup, options, RESULT).hostname;
    }
    function getPublicSuffix(url, options = {}) {
      resetResult(RESULT);
      return parseImpl(url, 2, suffixLookup, options, RESULT).publicSuffix;
    }
    function getDomain2(url, options = {}) {
      resetResult(RESULT);
      return parseImpl(url, 3, suffixLookup, options, RESULT).domain;
    }
    function getSubdomain(url, options = {}) {
      resetResult(RESULT);
      return parseImpl(url, 4, suffixLookup, options, RESULT).subdomain;
    }
    function getDomainWithoutSuffix(url, options = {}) {
      resetResult(RESULT);
      return parseImpl(url, 5, suffixLookup, options, RESULT).domainWithoutSuffix;
    }
    exports.getDomain = getDomain2;
    exports.getDomainWithoutSuffix = getDomainWithoutSuffix;
    exports.getHostname = getHostname;
    exports.getPublicSuffix = getPublicSuffix;
    exports.getSubdomain = getSubdomain;
    exports.parse = parse2;
  }
});

// packages/channel-core/src/api/client.ts
import { createHash as createHash2 } from "node:crypto";

// packages/channel-core/src/api/response.ts
var MAX_HTTP_RESPONSE_BYTES = 10 * 1024 * 1024;
var MAX_HTTP_ERROR_BYTES = 64 * 1024;
var ResponseTooLargeError = class extends Error {
};
async function readBoundedResponse(response, maxBytes = MAX_HTTP_RESPONSE_BYTES) {
  const declaredLength = Number(response.headers.get("Content-Length"));
  if (Number.isFinite(declaredLength) && declaredLength > maxBytes) {
    await response.body?.cancel().catch(() => {
    });
    throw new ResponseTooLargeError(`HTTP response exceeds maximum size of ${maxBytes} bytes`);
  }
  if (!response.body) return "";
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {
        });
        throw new ResponseTooLargeError(`HTTP response exceeds maximum size of ${maxBytes} bytes`);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const body = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    body.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder("utf-8", { fatal: true }).decode(body);
}
async function readSafeErrorExcerpt(response) {
  const text2 = await readBoundedResponse(response, MAX_HTTP_ERROR_BYTES);
  return text2.replace(/[\u0000-\u001f\u007f-\u009f]/g, " ").replace(/\s+/g, " ").trim();
}
async function readBoundedJSON(response) {
  return JSON.parse(await readBoundedResponse(response));
}

// packages/channel-core/src/identity/canonical.ts
function compareByCodePoint(a, b) {
  for (let i = 0; i < a.length && i < b.length; ) {
    const x = a.codePointAt(i);
    const y = b.codePointAt(i);
    if (x !== y) return x < y ? -1 : 1;
    i += x > 65535 ? 2 : 1;
  }
  return a.length - b.length;
}
function canonicalJSONValue(value, unsupported) {
  if (Array.isArray(value)) return `[${value.map((item) => canonicalJSONValue(item, unsupported)).join(",")}]`;
  if (value !== null && typeof value === "object") {
    const obj = value;
    return `{${Object.keys(obj).sort(compareByCodePoint).map((key) => `${JSON.stringify(key)}:${canonicalJSONValue(obj[key], unsupported)}`).join(",")}}`;
  }
  if (typeof value === "string" || typeof value === "boolean" || value === null || typeof value === "number" && Number.isSafeInteger(value)) return JSON.stringify(value);
  throw new Error(unsupported);
}
function escapeJSONString(s) {
  let result = "";
  for (const ch of s) {
    const code = ch.codePointAt(0);
    switch (ch) {
      case '"':
        result += '\\"';
        break;
      case "\\":
        result += "\\\\";
        break;
      case "\n":
        result += "\\n";
        break;
      case "\r":
        result += "\\r";
        break;
      case "	":
        result += "\\t";
        break;
      case "\b":
        result += "\\b";
        break;
      case "\f":
        result += "\\f";
        break;
      default:
        if (code < 32) {
          result += "\\u" + code.toString(16).padStart(4, "0");
        } else {
          result += ch;
        }
    }
  }
  return result;
}
function canonicalStringObject(fields) {
  const sorted = [...fields].sort(([left], [right]) => compareByCodePoint(left, right));
  const members = sorted.map(
    ([key, value]) => `"${escapeJSONString(key)}":"${escapeJSONString(value)}"`
  );
  return `{${members.join(",")}}`;
}

// packages/channel-core/src/identity/did.ts
import { createHash } from "node:crypto";

// packages/channel-core/node_modules/@noble/ed25519/index.js
var ed25519_CURVE = {
  p: 0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffedn,
  n: 0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3edn,
  h: 8n,
  a: 0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffecn,
  d: 0x52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3n,
  Gx: 0x216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51an,
  Gy: 0x6666666666666666666666666666666666666666666666666666666666666658n
};
var { p: P, n: N, Gx, Gy, a: _a, d: _d } = ed25519_CURVE;
var h = 8n;
var L = 32;
var L2 = 64;
var err = (m = "") => {
  throw new Error(m);
};
var isBig = (n) => typeof n === "bigint";
var isStr = (s) => typeof s === "string";
var isBytes = (a) => a instanceof Uint8Array || ArrayBuffer.isView(a) && a.constructor.name === "Uint8Array";
var abytes = (a, l) => !isBytes(a) || typeof l === "number" && l > 0 && a.length !== l ? err("Uint8Array expected") : a;
var u8n = (len) => new Uint8Array(len);
var u8fr = (buf) => Uint8Array.from(buf);
var padh = (n, pad) => n.toString(16).padStart(pad, "0");
var bytesToHex = (b) => Array.from(abytes(b)).map((e) => padh(e, 2)).join("");
var C = { _0: 48, _9: 57, A: 65, F: 70, a: 97, f: 102 };
var _ch = (ch) => {
  if (ch >= C._0 && ch <= C._9)
    return ch - C._0;
  if (ch >= C.A && ch <= C.F)
    return ch - (C.A - 10);
  if (ch >= C.a && ch <= C.f)
    return ch - (C.a - 10);
  return;
};
var hexToBytes = (hex) => {
  const e = "hex invalid";
  if (!isStr(hex))
    return err(e);
  const hl = hex.length;
  const al = hl / 2;
  if (hl % 2)
    return err(e);
  const array = u8n(al);
  for (let ai = 0, hi = 0; ai < al; ai++, hi += 2) {
    const n1 = _ch(hex.charCodeAt(hi));
    const n2 = _ch(hex.charCodeAt(hi + 1));
    if (n1 === void 0 || n2 === void 0)
      return err(e);
    array[ai] = n1 * 16 + n2;
  }
  return array;
};
var toU8 = (a, len) => abytes(isStr(a) ? hexToBytes(a) : u8fr(abytes(a)), len);
var cr = () => globalThis?.crypto;
var subtle = () => cr()?.subtle ?? err("crypto.subtle must be defined");
var concatBytes = (...arrs) => {
  const r = u8n(arrs.reduce((sum, a) => sum + abytes(a).length, 0));
  let pad = 0;
  arrs.forEach((a) => {
    r.set(a, pad);
    pad += a.length;
  });
  return r;
};
var randomBytes = (len = L) => {
  const c = cr();
  return c.getRandomValues(u8n(len));
};
var big = BigInt;
var arange = (n, min, max, msg = "bad number: out of range") => isBig(n) && min <= n && n < max ? n : err(msg);
var M = (a, b = P) => {
  const r = a % b;
  return r >= 0n ? r : b + r;
};
var modN = (a) => M(a, N);
var invert = (num, md) => {
  if (num === 0n || md <= 0n)
    err("no inverse n=" + num + " mod=" + md);
  let a = M(num, md), b = md, x = 0n, y = 1n, u = 1n, v = 0n;
  while (a !== 0n) {
    const q = b / a, r = b % a;
    const m = x - u * q, n = y - v * q;
    b = a, a = r, x = u, y = v, u = m, v = n;
  }
  return b === 1n ? M(x, md) : err("no inverse");
};
var callHash = (name) => {
  const fn = etc[name];
  if (typeof fn !== "function")
    err("hashes." + name + " not set");
  return fn;
};
var apoint = (p) => p instanceof Point ? p : err("Point expected");
var B256 = 2n ** 256n;
var Point = class _Point {
  static BASE;
  static ZERO;
  ex;
  ey;
  ez;
  et;
  constructor(ex, ey, ez, et) {
    const max = B256;
    this.ex = arange(ex, 0n, max);
    this.ey = arange(ey, 0n, max);
    this.ez = arange(ez, 1n, max);
    this.et = arange(et, 0n, max);
    Object.freeze(this);
  }
  static fromAffine(p) {
    return new _Point(p.x, p.y, 1n, M(p.x * p.y));
  }
  /** RFC8032 5.1.3: Uint8Array to Point. */
  static fromBytes(hex, zip215 = false) {
    const d = _d;
    const normed = u8fr(abytes(hex, L));
    const lastByte = hex[31];
    normed[31] = lastByte & ~128;
    const y = bytesToNumLE(normed);
    const max = zip215 ? B256 : P;
    arange(y, 0n, max);
    const y2 = M(y * y);
    const u = M(y2 - 1n);
    const v = M(d * y2 + 1n);
    let { isValid, value: x } = uvRatio(u, v);
    if (!isValid)
      err("bad point: y not sqrt");
    const isXOdd = (x & 1n) === 1n;
    const isLastByteOdd = (lastByte & 128) !== 0;
    if (!zip215 && x === 0n && isLastByteOdd)
      err("bad point: x==0, isLastByteOdd");
    if (isLastByteOdd !== isXOdd)
      x = M(-x);
    return new _Point(x, y, 1n, M(x * y));
  }
  /** Checks if the point is valid and on-curve. */
  assertValidity() {
    const a = _a;
    const d = _d;
    const p = this;
    if (p.is0())
      throw new Error("bad point: ZERO");
    const { ex: X, ey: Y, ez: Z, et: T } = p;
    const X2 = M(X * X);
    const Y2 = M(Y * Y);
    const Z2 = M(Z * Z);
    const Z4 = M(Z2 * Z2);
    const aX2 = M(X2 * a);
    const left = M(Z2 * M(aX2 + Y2));
    const right = M(Z4 + M(d * M(X2 * Y2)));
    if (left !== right)
      throw new Error("bad point: equation left != right (1)");
    const XY = M(X * Y);
    const ZT = M(Z * T);
    if (XY !== ZT)
      throw new Error("bad point: equation left != right (2)");
    return this;
  }
  /** Equality check: compare points P&Q. */
  equals(other) {
    const { ex: X1, ey: Y1, ez: Z1 } = this;
    const { ex: X2, ey: Y2, ez: Z2 } = apoint(other);
    const X1Z2 = M(X1 * Z2);
    const X2Z1 = M(X2 * Z1);
    const Y1Z2 = M(Y1 * Z2);
    const Y2Z1 = M(Y2 * Z1);
    return X1Z2 === X2Z1 && Y1Z2 === Y2Z1;
  }
  is0() {
    return this.equals(I);
  }
  /** Flip point over y coordinate. */
  negate() {
    return new _Point(M(-this.ex), this.ey, this.ez, M(-this.et));
  }
  /** Point doubling. Complete formula. Cost: `4M + 4S + 1*a + 6add + 1*2`. */
  double() {
    const { ex: X1, ey: Y1, ez: Z1 } = this;
    const a = _a;
    const A = M(X1 * X1);
    const B = M(Y1 * Y1);
    const C2 = M(2n * M(Z1 * Z1));
    const D = M(a * A);
    const x1y1 = X1 + Y1;
    const E = M(M(x1y1 * x1y1) - A - B);
    const G2 = D + B;
    const F = G2 - C2;
    const H = D - B;
    const X3 = M(E * F);
    const Y3 = M(G2 * H);
    const T3 = M(E * H);
    const Z3 = M(F * G2);
    return new _Point(X3, Y3, Z3, T3);
  }
  /** Point addition. Complete formula. Cost: `8M + 1*k + 8add + 1*2`. */
  add(other) {
    const { ex: X1, ey: Y1, ez: Z1, et: T1 } = this;
    const { ex: X2, ey: Y2, ez: Z2, et: T2 } = apoint(other);
    const a = _a;
    const d = _d;
    const A = M(X1 * X2);
    const B = M(Y1 * Y2);
    const C2 = M(T1 * d * T2);
    const D = M(Z1 * Z2);
    const E = M((X1 + Y1) * (X2 + Y2) - A - B);
    const F = M(D - C2);
    const G2 = M(D + C2);
    const H = M(B - a * A);
    const X3 = M(E * F);
    const Y3 = M(G2 * H);
    const T3 = M(E * H);
    const Z3 = M(F * G2);
    return new _Point(X3, Y3, Z3, T3);
  }
  /**
   * Point-by-scalar multiplication. Scalar must be in range 1 <= n < CURVE.n.
   * Uses {@link wNAF} for base point.
   * Uses fake point to mitigate side-channel leakage.
   * @param n scalar by which point is multiplied
   * @param safe safe mode guards against timing attacks; unsafe mode is faster
   */
  multiply(n, safe = true) {
    if (!safe && (n === 0n || this.is0()))
      return I;
    arange(n, 1n, N);
    if (n === 1n)
      return this;
    if (this.equals(G))
      return wNAF(n).p;
    let p = I;
    let f = G;
    for (let d = this; n > 0n; d = d.double(), n >>= 1n) {
      if (n & 1n)
        p = p.add(d);
      else if (safe)
        f = f.add(d);
    }
    return p;
  }
  /** Convert point to 2d xy affine point. (X, Y, Z) ∋ (x=X/Z, y=Y/Z) */
  toAffine() {
    const { ex: x, ey: y, ez: z } = this;
    if (this.equals(I))
      return { x: 0n, y: 1n };
    const iz = invert(z, P);
    if (M(z * iz) !== 1n)
      err("invalid inverse");
    return { x: M(x * iz), y: M(y * iz) };
  }
  toBytes() {
    const { x, y } = this.assertValidity().toAffine();
    const b = numTo32bLE(y);
    b[31] |= x & 1n ? 128 : 0;
    return b;
  }
  toHex() {
    return bytesToHex(this.toBytes());
  }
  // encode to hex string
  clearCofactor() {
    return this.multiply(big(h), false);
  }
  isSmallOrder() {
    return this.clearCofactor().is0();
  }
  isTorsionFree() {
    let p = this.multiply(N / 2n, false).double();
    if (N % 2n)
      p = p.add(this);
    return p.is0();
  }
  static fromHex(hex, zip215) {
    return _Point.fromBytes(toU8(hex), zip215);
  }
  get x() {
    return this.toAffine().x;
  }
  get y() {
    return this.toAffine().y;
  }
  toRawBytes() {
    return this.toBytes();
  }
};
var G = new Point(Gx, Gy, 1n, M(Gx * Gy));
var I = new Point(0n, 1n, 1n, 0n);
Point.BASE = G;
Point.ZERO = I;
var numTo32bLE = (num) => hexToBytes(padh(arange(num, 0n, B256), L2)).reverse();
var bytesToNumLE = (b) => big("0x" + bytesToHex(u8fr(abytes(b)).reverse()));
var pow2 = (x, power) => {
  let r = x;
  while (power-- > 0n) {
    r *= r;
    r %= P;
  }
  return r;
};
var pow_2_252_3 = (x) => {
  const x2 = x * x % P;
  const b2 = x2 * x % P;
  const b4 = pow2(b2, 2n) * b2 % P;
  const b5 = pow2(b4, 1n) * x % P;
  const b10 = pow2(b5, 5n) * b5 % P;
  const b20 = pow2(b10, 10n) * b10 % P;
  const b40 = pow2(b20, 20n) * b20 % P;
  const b80 = pow2(b40, 40n) * b40 % P;
  const b160 = pow2(b80, 80n) * b80 % P;
  const b240 = pow2(b160, 80n) * b80 % P;
  const b250 = pow2(b240, 10n) * b10 % P;
  const pow_p_5_8 = pow2(b250, 2n) * x % P;
  return { pow_p_5_8, b2 };
};
var RM1 = 0x2b8324804fc1df0b2b4d00993dfbd7a72f431806ad2fe478c4ee1b274a0ea0b0n;
var uvRatio = (u, v) => {
  const v3 = M(v * v * v);
  const v7 = M(v3 * v3 * v);
  const pow = pow_2_252_3(u * v7).pow_p_5_8;
  let x = M(u * v3 * pow);
  const vx2 = M(v * x * x);
  const root1 = x;
  const root2 = M(x * RM1);
  const useRoot1 = vx2 === u;
  const useRoot2 = vx2 === M(-u);
  const noRoot = vx2 === M(-u * RM1);
  if (useRoot1)
    x = root1;
  if (useRoot2 || noRoot)
    x = root2;
  if ((M(x) & 1n) === 1n)
    x = M(-x);
  return { isValid: useRoot1 || useRoot2, value: x };
};
var modL_LE = (hash2) => modN(bytesToNumLE(hash2));
var sha512s = (...m) => callHash("sha512Sync")(...m);
var hash2extK = (hashed) => {
  const head = hashed.slice(0, L);
  head[0] &= 248;
  head[31] &= 127;
  head[31] |= 64;
  const prefix = hashed.slice(L, L2);
  const scalar = modL_LE(head);
  const point = G.multiply(scalar);
  const pointBytes = point.toBytes();
  return { head, prefix, scalar, point, pointBytes };
};
var getExtendedPublicKey = (priv) => hash2extK(sha512s(toU8(priv, L)));
var getPublicKey = (priv) => getExtendedPublicKey(priv).pointBytes;
var hashFinishS = (res) => res.finish(sha512s(res.hashable));
var _sign = (e, rBytes, msg) => {
  const { pointBytes: P2, scalar: s } = e;
  const r = modL_LE(rBytes);
  const R = G.multiply(r).toBytes();
  const hashable = concatBytes(R, P2, msg);
  const finish = (hashed) => {
    const S = modN(r + modL_LE(hashed) * s);
    return abytes(concatBytes(R, numTo32bLE(S)), L2);
  };
  return { hashable, finish };
};
var sign = (msg, privKey) => {
  const m = toU8(msg);
  const e = getExtendedPublicKey(privKey);
  const rBytes = sha512s(e.prefix, m);
  return hashFinishS(_sign(e, rBytes, m));
};
var etc = {
  sha512Async: async (...messages) => {
    const s = subtle();
    const m = concatBytes(...messages);
    return u8n(await s.digest("SHA-512", m.buffer));
  },
  sha512Sync: void 0,
  bytesToHex,
  hexToBytes,
  concatBytes,
  mod: M,
  invert,
  randomBytes
};
var W = 8;
var scalarBits = 256;
var pwindows = Math.ceil(scalarBits / W) + 1;
var pwindowSize = 2 ** (W - 1);
var precompute = () => {
  const points = [];
  let p = G;
  let b = p;
  for (let w = 0; w < pwindows; w++) {
    b = p;
    points.push(b);
    for (let i = 1; i < pwindowSize; i++) {
      b = b.add(p);
      points.push(b);
    }
    p = b.double();
  }
  return points;
};
var Gpows = void 0;
var ctneg = (cnd, p) => {
  const n = p.negate();
  return cnd ? n : p;
};
var wNAF = (n) => {
  const comp = Gpows || (Gpows = precompute());
  let p = I;
  let f = G;
  const pow_2_w = 2 ** W;
  const maxNum = pow_2_w;
  const mask = big(pow_2_w - 1);
  const shiftBy = big(W);
  for (let w = 0; w < pwindows; w++) {
    let wbits = Number(n & mask);
    n >>= shiftBy;
    if (wbits > pwindowSize) {
      wbits -= maxNum;
      n += 1n;
    }
    const off = w * pwindowSize;
    const offF = off;
    const offP = off + Math.abs(wbits) - 1;
    const isEven = w % 2 !== 0;
    const isNeg = wbits < 0;
    if (wbits === 0) {
      f = f.add(ctneg(isEven, comp[offF]));
    } else {
      p = p.add(ctneg(isNeg, comp[offP]));
    }
  }
  return { p, f };
};

// packages/channel-core/node_modules/@noble/hashes/utils.js
function isBytes2(a) {
  return a instanceof Uint8Array || ArrayBuffer.isView(a) && a.constructor.name === "Uint8Array" && "BYTES_PER_ELEMENT" in a && a.BYTES_PER_ELEMENT === 1;
}
function abytes2(value, length, title = "") {
  const bytes = isBytes2(value);
  const len = value?.length;
  const needsLen = length !== void 0;
  if (!bytes || needsLen && len !== length) {
    const prefix = title && `"${title}" `;
    const ofLen = needsLen ? ` of length ${length}` : "";
    const got = bytes ? `length=${len}` : `type=${typeof value}`;
    const message = prefix + "expected Uint8Array" + ofLen + ", got " + got;
    if (!bytes)
      throw new TypeError(message);
    throw new RangeError(message);
  }
  return value;
}
function aexists(instance, checkFinished = true) {
  if (instance.destroyed)
    throw new Error("Hash instance has been destroyed");
  if (checkFinished && instance.finished)
    throw new Error("Hash#digest() has already been called");
}
function aoutput(out, instance) {
  abytes2(out, void 0, "digestInto() output");
  const min = instance.outputLen;
  if (out.length < min) {
    throw new RangeError('"digestInto() output" expected to be of length >=' + min);
  }
}
function clean(...arrays) {
  for (let i = 0; i < arrays.length; i++) {
    arrays[i].fill(0);
  }
}
function createView(arr) {
  return new DataView(arr.buffer, arr.byteOffset, arr.byteLength);
}
function rotr(word, shift) {
  return word << 32 - shift | word >>> shift;
}
function createHasher(hashCons, info = {}) {
  const hashC = (msg, opts) => hashCons(opts).update(msg).digest();
  const tmp = hashCons(void 0);
  hashC.outputLen = tmp.outputLen;
  hashC.blockLen = tmp.blockLen;
  hashC.canXOF = tmp.canXOF;
  hashC.create = (opts) => hashCons(opts);
  Object.assign(hashC, info);
  return Object.freeze(hashC);
}
var oidNist = (suffix) => ({
  // Current NIST hashAlgs suffixes used here fit in one DER subidentifier octet.
  // Larger suffix values would need base-128 OID encoding and a different length byte.
  oid: Uint8Array.from([6, 9, 96, 134, 72, 1, 101, 3, 4, 2, suffix])
});

// packages/channel-core/node_modules/@noble/hashes/_md.js
function Chi(a, b, c) {
  return a & b ^ ~a & c;
}
function Maj(a, b, c) {
  return a & b ^ a & c ^ b & c;
}
var HashMD = class {
  blockLen;
  outputLen;
  canXOF = false;
  padOffset;
  isLE;
  // For partial updates less than block size
  buffer;
  view;
  finished = false;
  length = 0;
  pos = 0;
  destroyed = false;
  constructor(blockLen, outputLen, padOffset, isLE) {
    this.blockLen = blockLen;
    this.outputLen = outputLen;
    this.padOffset = padOffset;
    this.isLE = isLE;
    this.buffer = new Uint8Array(blockLen);
    this.view = createView(this.buffer);
  }
  update(data) {
    aexists(this);
    abytes2(data);
    const { view, buffer, blockLen } = this;
    const len = data.length;
    for (let pos = 0; pos < len; ) {
      const take = Math.min(blockLen - this.pos, len - pos);
      if (take === blockLen) {
        const dataView = createView(data);
        for (; blockLen <= len - pos; pos += blockLen)
          this.process(dataView, pos);
        continue;
      }
      buffer.set(data.subarray(pos, pos + take), this.pos);
      this.pos += take;
      pos += take;
      if (this.pos === blockLen) {
        this.process(view, 0);
        this.pos = 0;
      }
    }
    this.length += data.length;
    this.roundClean();
    return this;
  }
  digestInto(out) {
    aexists(this);
    aoutput(out, this);
    this.finished = true;
    const { buffer, view, blockLen, isLE } = this;
    let { pos } = this;
    buffer[pos++] = 128;
    clean(this.buffer.subarray(pos));
    if (this.padOffset > blockLen - pos) {
      this.process(view, 0);
      pos = 0;
    }
    for (let i = pos; i < blockLen; i++)
      buffer[i] = 0;
    view.setBigUint64(blockLen - 8, BigInt(this.length * 8), isLE);
    this.process(view, 0);
    const oview = createView(out);
    const len = this.outputLen;
    if (len % 4)
      throw new Error("_sha2: outputLen must be aligned to 32bit");
    const outLen = len / 4;
    const state = this.get();
    if (outLen > state.length)
      throw new Error("_sha2: outputLen bigger than state");
    for (let i = 0; i < outLen; i++)
      oview.setUint32(4 * i, state[i], isLE);
  }
  digest() {
    const { buffer, outputLen } = this;
    this.digestInto(buffer);
    const res = buffer.slice(0, outputLen);
    this.destroy();
    return res;
  }
  _cloneInto(to) {
    to ||= new this.constructor();
    to.set(...this.get());
    const { blockLen, buffer, length, finished, destroyed, pos } = this;
    to.destroyed = destroyed;
    to.finished = finished;
    to.length = length;
    to.pos = pos;
    if (length % blockLen)
      to.buffer.set(buffer);
    return to;
  }
  clone() {
    return this._cloneInto();
  }
};
var SHA256_IV = /* @__PURE__ */ Uint32Array.from([
  1779033703,
  3144134277,
  1013904242,
  2773480762,
  1359893119,
  2600822924,
  528734635,
  1541459225
]);
var SHA512_IV = /* @__PURE__ */ Uint32Array.from([
  1779033703,
  4089235720,
  3144134277,
  2227873595,
  1013904242,
  4271175723,
  2773480762,
  1595750129,
  1359893119,
  2917565137,
  2600822924,
  725511199,
  528734635,
  4215389547,
  1541459225,
  327033209
]);

// packages/channel-core/node_modules/@noble/hashes/_u64.js
var U32_MASK64 = /* @__PURE__ */ BigInt(2 ** 32 - 1);
var _32n = /* @__PURE__ */ BigInt(32);
function fromBig(n, le = false) {
  if (le)
    return { h: Number(n & U32_MASK64), l: Number(n >> _32n & U32_MASK64) };
  return { h: Number(n >> _32n & U32_MASK64) | 0, l: Number(n & U32_MASK64) | 0 };
}
function split(lst, le = false) {
  const len = lst.length;
  let Ah = new Uint32Array(len);
  let Al = new Uint32Array(len);
  for (let i = 0; i < len; i++) {
    const { h: h2, l } = fromBig(lst[i], le);
    [Ah[i], Al[i]] = [h2, l];
  }
  return [Ah, Al];
}
var shrSH = (h2, _l, s) => h2 >>> s;
var shrSL = (h2, l, s) => h2 << 32 - s | l >>> s;
var rotrSH = (h2, l, s) => h2 >>> s | l << 32 - s;
var rotrSL = (h2, l, s) => h2 << 32 - s | l >>> s;
var rotrBH = (h2, l, s) => h2 << 64 - s | l >>> s - 32;
var rotrBL = (h2, l, s) => h2 >>> s - 32 | l << 64 - s;
function add(Ah, Al, Bh, Bl) {
  const l = (Al >>> 0) + (Bl >>> 0);
  return { h: Ah + Bh + (l / 2 ** 32 | 0) | 0, l: l | 0 };
}
var add3L = (Al, Bl, Cl) => (Al >>> 0) + (Bl >>> 0) + (Cl >>> 0);
var add3H = (low, Ah, Bh, Ch) => Ah + Bh + Ch + (low / 2 ** 32 | 0) | 0;
var add4L = (Al, Bl, Cl, Dl) => (Al >>> 0) + (Bl >>> 0) + (Cl >>> 0) + (Dl >>> 0);
var add4H = (low, Ah, Bh, Ch, Dh) => Ah + Bh + Ch + Dh + (low / 2 ** 32 | 0) | 0;
var add5L = (Al, Bl, Cl, Dl, El) => (Al >>> 0) + (Bl >>> 0) + (Cl >>> 0) + (Dl >>> 0) + (El >>> 0);
var add5H = (low, Ah, Bh, Ch, Dh, Eh) => Ah + Bh + Ch + Dh + Eh + (low / 2 ** 32 | 0) | 0;

// packages/channel-core/node_modules/@noble/hashes/sha2.js
var SHA256_K = /* @__PURE__ */ Uint32Array.from([
  1116352408,
  1899447441,
  3049323471,
  3921009573,
  961987163,
  1508970993,
  2453635748,
  2870763221,
  3624381080,
  310598401,
  607225278,
  1426881987,
  1925078388,
  2162078206,
  2614888103,
  3248222580,
  3835390401,
  4022224774,
  264347078,
  604807628,
  770255983,
  1249150122,
  1555081692,
  1996064986,
  2554220882,
  2821834349,
  2952996808,
  3210313671,
  3336571891,
  3584528711,
  113926993,
  338241895,
  666307205,
  773529912,
  1294757372,
  1396182291,
  1695183700,
  1986661051,
  2177026350,
  2456956037,
  2730485921,
  2820302411,
  3259730800,
  3345764771,
  3516065817,
  3600352804,
  4094571909,
  275423344,
  430227734,
  506948616,
  659060556,
  883997877,
  958139571,
  1322822218,
  1537002063,
  1747873779,
  1955562222,
  2024104815,
  2227730452,
  2361852424,
  2428436474,
  2756734187,
  3204031479,
  3329325298
]);
var SHA256_W = /* @__PURE__ */ new Uint32Array(64);
var SHA2_32B = class extends HashMD {
  constructor(outputLen) {
    super(64, outputLen, 8, false);
  }
  get() {
    const { A, B, C: C2, D, E, F, G: G2, H } = this;
    return [A, B, C2, D, E, F, G2, H];
  }
  // prettier-ignore
  set(A, B, C2, D, E, F, G2, H) {
    this.A = A | 0;
    this.B = B | 0;
    this.C = C2 | 0;
    this.D = D | 0;
    this.E = E | 0;
    this.F = F | 0;
    this.G = G2 | 0;
    this.H = H | 0;
  }
  process(view, offset) {
    for (let i = 0; i < 16; i++, offset += 4)
      SHA256_W[i] = view.getUint32(offset, false);
    for (let i = 16; i < 64; i++) {
      const W15 = SHA256_W[i - 15];
      const W2 = SHA256_W[i - 2];
      const s0 = rotr(W15, 7) ^ rotr(W15, 18) ^ W15 >>> 3;
      const s1 = rotr(W2, 17) ^ rotr(W2, 19) ^ W2 >>> 10;
      SHA256_W[i] = s1 + SHA256_W[i - 7] + s0 + SHA256_W[i - 16] | 0;
    }
    let { A, B, C: C2, D, E, F, G: G2, H } = this;
    for (let i = 0; i < 64; i++) {
      const sigma1 = rotr(E, 6) ^ rotr(E, 11) ^ rotr(E, 25);
      const T1 = H + sigma1 + Chi(E, F, G2) + SHA256_K[i] + SHA256_W[i] | 0;
      const sigma0 = rotr(A, 2) ^ rotr(A, 13) ^ rotr(A, 22);
      const T2 = sigma0 + Maj(A, B, C2) | 0;
      H = G2;
      G2 = F;
      F = E;
      E = D + T1 | 0;
      D = C2;
      C2 = B;
      B = A;
      A = T1 + T2 | 0;
    }
    A = A + this.A | 0;
    B = B + this.B | 0;
    C2 = C2 + this.C | 0;
    D = D + this.D | 0;
    E = E + this.E | 0;
    F = F + this.F | 0;
    G2 = G2 + this.G | 0;
    H = H + this.H | 0;
    this.set(A, B, C2, D, E, F, G2, H);
  }
  roundClean() {
    clean(SHA256_W);
  }
  destroy() {
    this.destroyed = true;
    this.set(0, 0, 0, 0, 0, 0, 0, 0);
    clean(this.buffer);
  }
};
var _SHA256 = class extends SHA2_32B {
  // We cannot use array here since array allows indexing by variable
  // which means optimizer/compiler cannot use registers.
  A = SHA256_IV[0] | 0;
  B = SHA256_IV[1] | 0;
  C = SHA256_IV[2] | 0;
  D = SHA256_IV[3] | 0;
  E = SHA256_IV[4] | 0;
  F = SHA256_IV[5] | 0;
  G = SHA256_IV[6] | 0;
  H = SHA256_IV[7] | 0;
  constructor() {
    super(32);
  }
};
var K512 = /* @__PURE__ */ (() => split([
  "0x428a2f98d728ae22",
  "0x7137449123ef65cd",
  "0xb5c0fbcfec4d3b2f",
  "0xe9b5dba58189dbbc",
  "0x3956c25bf348b538",
  "0x59f111f1b605d019",
  "0x923f82a4af194f9b",
  "0xab1c5ed5da6d8118",
  "0xd807aa98a3030242",
  "0x12835b0145706fbe",
  "0x243185be4ee4b28c",
  "0x550c7dc3d5ffb4e2",
  "0x72be5d74f27b896f",
  "0x80deb1fe3b1696b1",
  "0x9bdc06a725c71235",
  "0xc19bf174cf692694",
  "0xe49b69c19ef14ad2",
  "0xefbe4786384f25e3",
  "0x0fc19dc68b8cd5b5",
  "0x240ca1cc77ac9c65",
  "0x2de92c6f592b0275",
  "0x4a7484aa6ea6e483",
  "0x5cb0a9dcbd41fbd4",
  "0x76f988da831153b5",
  "0x983e5152ee66dfab",
  "0xa831c66d2db43210",
  "0xb00327c898fb213f",
  "0xbf597fc7beef0ee4",
  "0xc6e00bf33da88fc2",
  "0xd5a79147930aa725",
  "0x06ca6351e003826f",
  "0x142929670a0e6e70",
  "0x27b70a8546d22ffc",
  "0x2e1b21385c26c926",
  "0x4d2c6dfc5ac42aed",
  "0x53380d139d95b3df",
  "0x650a73548baf63de",
  "0x766a0abb3c77b2a8",
  "0x81c2c92e47edaee6",
  "0x92722c851482353b",
  "0xa2bfe8a14cf10364",
  "0xa81a664bbc423001",
  "0xc24b8b70d0f89791",
  "0xc76c51a30654be30",
  "0xd192e819d6ef5218",
  "0xd69906245565a910",
  "0xf40e35855771202a",
  "0x106aa07032bbd1b8",
  "0x19a4c116b8d2d0c8",
  "0x1e376c085141ab53",
  "0x2748774cdf8eeb99",
  "0x34b0bcb5e19b48a8",
  "0x391c0cb3c5c95a63",
  "0x4ed8aa4ae3418acb",
  "0x5b9cca4f7763e373",
  "0x682e6ff3d6b2b8a3",
  "0x748f82ee5defb2fc",
  "0x78a5636f43172f60",
  "0x84c87814a1f0ab72",
  "0x8cc702081a6439ec",
  "0x90befffa23631e28",
  "0xa4506cebde82bde9",
  "0xbef9a3f7b2c67915",
  "0xc67178f2e372532b",
  "0xca273eceea26619c",
  "0xd186b8c721c0c207",
  "0xeada7dd6cde0eb1e",
  "0xf57d4f7fee6ed178",
  "0x06f067aa72176fba",
  "0x0a637dc5a2c898a6",
  "0x113f9804bef90dae",
  "0x1b710b35131c471b",
  "0x28db77f523047d84",
  "0x32caab7b40c72493",
  "0x3c9ebe0a15c9bebc",
  "0x431d67c49c100d4c",
  "0x4cc5d4becb3e42b6",
  "0x597f299cfc657e2a",
  "0x5fcb6fab3ad6faec",
  "0x6c44198c4a475817"
].map((n) => BigInt(n))))();
var SHA512_Kh = /* @__PURE__ */ (() => K512[0])();
var SHA512_Kl = /* @__PURE__ */ (() => K512[1])();
var SHA512_W_H = /* @__PURE__ */ new Uint32Array(80);
var SHA512_W_L = /* @__PURE__ */ new Uint32Array(80);
var SHA2_64B = class extends HashMD {
  constructor(outputLen) {
    super(128, outputLen, 16, false);
  }
  // prettier-ignore
  get() {
    const { Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl } = this;
    return [Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl];
  }
  // prettier-ignore
  set(Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl) {
    this.Ah = Ah | 0;
    this.Al = Al | 0;
    this.Bh = Bh | 0;
    this.Bl = Bl | 0;
    this.Ch = Ch | 0;
    this.Cl = Cl | 0;
    this.Dh = Dh | 0;
    this.Dl = Dl | 0;
    this.Eh = Eh | 0;
    this.El = El | 0;
    this.Fh = Fh | 0;
    this.Fl = Fl | 0;
    this.Gh = Gh | 0;
    this.Gl = Gl | 0;
    this.Hh = Hh | 0;
    this.Hl = Hl | 0;
  }
  process(view, offset) {
    for (let i = 0; i < 16; i++, offset += 4) {
      SHA512_W_H[i] = view.getUint32(offset);
      SHA512_W_L[i] = view.getUint32(offset += 4);
    }
    for (let i = 16; i < 80; i++) {
      const W15h = SHA512_W_H[i - 15] | 0;
      const W15l = SHA512_W_L[i - 15] | 0;
      const s0h = rotrSH(W15h, W15l, 1) ^ rotrSH(W15h, W15l, 8) ^ shrSH(W15h, W15l, 7);
      const s0l = rotrSL(W15h, W15l, 1) ^ rotrSL(W15h, W15l, 8) ^ shrSL(W15h, W15l, 7);
      const W2h = SHA512_W_H[i - 2] | 0;
      const W2l = SHA512_W_L[i - 2] | 0;
      const s1h = rotrSH(W2h, W2l, 19) ^ rotrBH(W2h, W2l, 61) ^ shrSH(W2h, W2l, 6);
      const s1l = rotrSL(W2h, W2l, 19) ^ rotrBL(W2h, W2l, 61) ^ shrSL(W2h, W2l, 6);
      const SUMl = add4L(s0l, s1l, SHA512_W_L[i - 7], SHA512_W_L[i - 16]);
      const SUMh = add4H(SUMl, s0h, s1h, SHA512_W_H[i - 7], SHA512_W_H[i - 16]);
      SHA512_W_H[i] = SUMh | 0;
      SHA512_W_L[i] = SUMl | 0;
    }
    let { Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl } = this;
    for (let i = 0; i < 80; i++) {
      const sigma1h = rotrSH(Eh, El, 14) ^ rotrSH(Eh, El, 18) ^ rotrBH(Eh, El, 41);
      const sigma1l = rotrSL(Eh, El, 14) ^ rotrSL(Eh, El, 18) ^ rotrBL(Eh, El, 41);
      const CHIh = Eh & Fh ^ ~Eh & Gh;
      const CHIl = El & Fl ^ ~El & Gl;
      const T1ll = add5L(Hl, sigma1l, CHIl, SHA512_Kl[i], SHA512_W_L[i]);
      const T1h = add5H(T1ll, Hh, sigma1h, CHIh, SHA512_Kh[i], SHA512_W_H[i]);
      const T1l = T1ll | 0;
      const sigma0h = rotrSH(Ah, Al, 28) ^ rotrBH(Ah, Al, 34) ^ rotrBH(Ah, Al, 39);
      const sigma0l = rotrSL(Ah, Al, 28) ^ rotrBL(Ah, Al, 34) ^ rotrBL(Ah, Al, 39);
      const MAJh = Ah & Bh ^ Ah & Ch ^ Bh & Ch;
      const MAJl = Al & Bl ^ Al & Cl ^ Bl & Cl;
      Hh = Gh | 0;
      Hl = Gl | 0;
      Gh = Fh | 0;
      Gl = Fl | 0;
      Fh = Eh | 0;
      Fl = El | 0;
      ({ h: Eh, l: El } = add(Dh | 0, Dl | 0, T1h | 0, T1l | 0));
      Dh = Ch | 0;
      Dl = Cl | 0;
      Ch = Bh | 0;
      Cl = Bl | 0;
      Bh = Ah | 0;
      Bl = Al | 0;
      const All = add3L(T1l, sigma0l, MAJl);
      Ah = add3H(All, T1h, sigma0h, MAJh);
      Al = All | 0;
    }
    ({ h: Ah, l: Al } = add(this.Ah | 0, this.Al | 0, Ah | 0, Al | 0));
    ({ h: Bh, l: Bl } = add(this.Bh | 0, this.Bl | 0, Bh | 0, Bl | 0));
    ({ h: Ch, l: Cl } = add(this.Ch | 0, this.Cl | 0, Ch | 0, Cl | 0));
    ({ h: Dh, l: Dl } = add(this.Dh | 0, this.Dl | 0, Dh | 0, Dl | 0));
    ({ h: Eh, l: El } = add(this.Eh | 0, this.El | 0, Eh | 0, El | 0));
    ({ h: Fh, l: Fl } = add(this.Fh | 0, this.Fl | 0, Fh | 0, Fl | 0));
    ({ h: Gh, l: Gl } = add(this.Gh | 0, this.Gl | 0, Gh | 0, Gl | 0));
    ({ h: Hh, l: Hl } = add(this.Hh | 0, this.Hl | 0, Hh | 0, Hl | 0));
    this.set(Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl);
  }
  roundClean() {
    clean(SHA512_W_H, SHA512_W_L);
  }
  destroy() {
    this.destroyed = true;
    clean(this.buffer);
    this.set(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
  }
};
var _SHA512 = class extends SHA2_64B {
  Ah = SHA512_IV[0] | 0;
  Al = SHA512_IV[1] | 0;
  Bh = SHA512_IV[2] | 0;
  Bl = SHA512_IV[3] | 0;
  Ch = SHA512_IV[4] | 0;
  Cl = SHA512_IV[5] | 0;
  Dh = SHA512_IV[6] | 0;
  Dl = SHA512_IV[7] | 0;
  Eh = SHA512_IV[8] | 0;
  El = SHA512_IV[9] | 0;
  Fh = SHA512_IV[10] | 0;
  Fl = SHA512_IV[11] | 0;
  Gh = SHA512_IV[12] | 0;
  Gl = SHA512_IV[13] | 0;
  Hh = SHA512_IV[14] | 0;
  Hl = SHA512_IV[15] | 0;
  constructor() {
    super(64);
  }
};
var sha256 = /* @__PURE__ */ createHasher(
  () => new _SHA256(),
  /* @__PURE__ */ oidNist(1)
);
var sha512 = /* @__PURE__ */ createHasher(
  () => new _SHA512(),
  /* @__PURE__ */ oidNist(3)
);

// packages/channel-core/src/identity/signature_wire.ts
etc.sha512Sync = (...messages) => sha512(etc.concatBytes(...messages));
function signBytes(input) {
  return sign(input.message, input.seed);
}
function publicKeyFromSeed(seed) {
  return getPublicKey(seed);
}
function littleEndian(bytes) {
  let value = 0n;
  for (let index = bytes.length - 1; index >= 0; index -= 1) {
    value = value << 8n | BigInt(bytes[index]);
  }
  return value;
}
function canonicalPoint(encoded) {
  if (!canonicalPointEncoding(encoded)) return void 0;
  let point;
  try {
    point = Point.fromHex(encoded, false);
  } catch {
    return void 0;
  }
  if (point.is0()) return void 0;
  return point;
}
function primeSubgroupPoint(encoded) {
  const point = canonicalPoint(encoded);
  return point?.isTorsionFree() ? point : void 0;
}
function verifyBytes(proof) {
  const { signature, message, publicKey, profile = 0 /* Message */ } = proof;
  const publicPoint = primeSubgroupPoint(publicKey);
  if (!publicPoint || signature.length !== 64) return false;
  const encodedR = signature.subarray(0, 32);
  const pointR = profile === 1 /* IdentityCertificate */ ? primeSubgroupPoint(encodedR) : canonicalPoint(encodedR);
  const scalarS = littleEndian(signature.subarray(32));
  if (!pointR || scalarS >= ed25519_CURVE.n) return false;
  const challenge = littleEndian(
    sha512(etc.concatBytes(encodedR, publicKey, message))
  ) % ed25519_CURVE.n;
  const left = scalarS === 0n ? Point.ZERO : Point.BASE.multiply(scalarS);
  const challengePoint = challenge === 0n ? Point.ZERO : publicPoint.multiply(challenge);
  return left.equals(pointR.add(challengePoint));
}
function canonicalPointEncoding(encoded) {
  if (encoded.length !== 32) return false;
  const coordinate = littleEndian(encoded);
  const sign2 = coordinate >> 255n;
  const y = coordinate & (1n << 255n) - 1n;
  const fieldPrime = (1n << 255n) - 19n;
  return y < fieldPrime && !(sign2 === 1n && (y === 1n || y === fieldPrime - 1n));
}

// packages/channel-core/node_modules/base-x/src/esm/index.js
function base(ALPHABET2) {
  if (ALPHABET2.length >= 255) {
    throw new TypeError("Alphabet too long");
  }
  const BASE_MAP = new Uint8Array(256);
  for (let j = 0; j < BASE_MAP.length; j++) {
    BASE_MAP[j] = 255;
  }
  for (let i = 0; i < ALPHABET2.length; i++) {
    const x = ALPHABET2.charAt(i);
    const xc = x.charCodeAt(0);
    if (BASE_MAP[xc] !== 255) {
      throw new TypeError(x + " is ambiguous");
    }
    BASE_MAP[xc] = i;
  }
  const BASE = ALPHABET2.length;
  const LEADER = ALPHABET2.charAt(0);
  const FACTOR = Math.log(BASE) / Math.log(256);
  const iFACTOR = Math.log(256) / Math.log(BASE);
  function encode(source) {
    if (source instanceof Uint8Array) {
    } else if (ArrayBuffer.isView(source)) {
      source = new Uint8Array(source.buffer, source.byteOffset, source.byteLength);
    } else if (Array.isArray(source)) {
      source = Uint8Array.from(source);
    }
    if (!(source instanceof Uint8Array)) {
      throw new TypeError("Expected Uint8Array");
    }
    if (source.length === 0) {
      return "";
    }
    let zeroes = 0;
    let length = 0;
    let pbegin = 0;
    const pend = source.length;
    while (pbegin !== pend && source[pbegin] === 0) {
      pbegin++;
      zeroes++;
    }
    const size = (pend - pbegin) * iFACTOR + 1 >>> 0;
    const b58 = new Uint8Array(size);
    while (pbegin !== pend) {
      let carry = source[pbegin];
      let i = 0;
      for (let it1 = size - 1; (carry !== 0 || i < length) && it1 !== -1; it1--, i++) {
        carry += 256 * b58[it1] >>> 0;
        b58[it1] = carry % BASE >>> 0;
        carry = carry / BASE >>> 0;
      }
      if (carry !== 0) {
        throw new Error("Non-zero carry");
      }
      length = i;
      pbegin++;
    }
    let it2 = size - length;
    while (it2 !== size && b58[it2] === 0) {
      it2++;
    }
    let str2 = LEADER.repeat(zeroes);
    for (; it2 < size; ++it2) {
      str2 += ALPHABET2.charAt(b58[it2]);
    }
    return str2;
  }
  function decodeUnsafe(source) {
    if (typeof source !== "string") {
      throw new TypeError("Expected String");
    }
    if (source.length === 0) {
      return new Uint8Array();
    }
    let psz = 0;
    let zeroes = 0;
    let length = 0;
    while (source[psz] === LEADER) {
      zeroes++;
      psz++;
    }
    const size = (source.length - psz) * FACTOR + 1 >>> 0;
    const b256 = new Uint8Array(size);
    while (psz < source.length) {
      const charCode = source.charCodeAt(psz);
      if (charCode > 255) {
        return;
      }
      let carry = BASE_MAP[charCode];
      if (carry === 255) {
        return;
      }
      let i = 0;
      for (let it3 = size - 1; (carry !== 0 || i < length) && it3 !== -1; it3--, i++) {
        carry += BASE * b256[it3] >>> 0;
        b256[it3] = carry % 256 >>> 0;
        carry = carry / 256 >>> 0;
      }
      if (carry !== 0) {
        throw new Error("Non-zero carry");
      }
      length = i;
      psz++;
    }
    let it4 = size - length;
    while (it4 !== size && b256[it4] === 0) {
      it4++;
    }
    const vch = new Uint8Array(zeroes + (size - it4));
    let j = zeroes;
    while (it4 !== size) {
      vch[j++] = b256[it4++];
    }
    return vch;
  }
  function decode(string) {
    const buffer = decodeUnsafe(string);
    if (buffer) {
      return buffer;
    }
    throw new Error("Non-base" + BASE + " character");
  }
  return {
    encode,
    decodeUnsafe,
    decode
  };
}
var esm_default = base;

// packages/channel-core/node_modules/bs58/src/esm/index.js
var ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
var esm_default2 = esm_default(ALPHABET);

// packages/channel-core/src/identity/did.ts
var DID_KEY_PREFIX = "did:key:z";
var ED25519_MULTICODEC = new Uint8Array([237, 1]);
function computeDIDKey(publicKey) {
  const buf = new Uint8Array(2 + publicKey.length);
  buf.set(ED25519_MULTICODEC);
  buf.set(publicKey, 2);
  return DID_KEY_PREFIX + esm_default2.encode(buf);
}
function extractPublicKey(did) {
  if (!did.startsWith(DID_KEY_PREFIX)) {
    throw new Error(`invalid did:key: missing prefix "${DID_KEY_PREFIX}"`);
  }
  const decoded = esm_default2.decode(did.slice(DID_KEY_PREFIX.length));
  if (decoded.length !== 34) {
    throw new Error(
      `invalid did:key: expected 34 bytes, got ${decoded.length}`
    );
  }
  if (decoded[0] !== 237 || decoded[1] !== 1) {
    throw new Error(
      `invalid did:key: expected Ed25519 multicodec 0xed01, got 0x${decoded[0].toString(16).padStart(2, "0")}${decoded[1].toString(16).padStart(2, "0")}`
    );
  }
  const publicKey = decoded.slice(2);
  if (!primeSubgroupPoint(publicKey)) {
    throw new Error("invalid did:key: not a canonical prime-order Ed25519 public key");
  }
  return publicKey;
}
function computeStableID(publicKey) {
  const hash2 = createHash("sha256").update(publicKey).digest();
  return "did:aw:" + esm_default2.encode(hash2.subarray(0, 20));
}

// packages/channel-core/src/api/client.ts
function canonicalTimestamp() {
  return (/* @__PURE__ */ new Date()).toISOString().replace(/\.\d{3}Z$/, "Z");
}
function signedTarget(baseURL, path, method, bodyText) {
  const url = new URL(baseURL + path);
  return {
    aud: `${url.protocol}//${url.host}`,
    method: method.toUpperCase(),
    path: `${url.pathname}${url.search}` || "/",
    body_sha256: createHash2("sha256").update(bodyText, "utf-8").digest("hex")
  };
}
function signCanonical(payload, signingKey) {
  const canonicalPayload = canonicalJSONValue(payload, "unsupported request signing value");
  return {
    did: computeDIDKey(publicKeyFromSeed(signingKey)),
    signature: Buffer.from(signBytes({ message: new TextEncoder().encode(canonicalPayload), seed: signingKey })).toString("base64").replace(/=+$/, ""),
    canonicalPayload,
    signedPayload: Buffer.from(canonicalPayload, "utf-8").toString("base64url")
  };
}
function signRequestHeaders(options) {
  const target = signedTarget(options.baseURL, options.path, options.method, options.bodyText || "");
  const signed = signCanonical({ v: 2, ...target, [options.claim]: options.value, timestamp: options.timestamp, ...options.standing ? { standing: options.standing } : {} }, options.signingKey);
  return {
    Authorization: `DIDKey ${signed.did} ${signed.signature}`,
    "X-AWEB-Timestamp": options.timestamp,
    "X-AWEB-Signed-Payload": signed.signedPayload,
    canonicalPayload: signed.canonicalPayload
  };
}
function signIdentityGrantHeaders(options) {
  const target = signedTarget(options.baseURL, options.path, options.method, options.bodyText || "");
  const signed = signCanonical({ v: 1, auth: "identity-grant", ...target, grant_id: options.grantID, timestamp: options.timestamp }, options.signingKey);
  return {
    Authorization: `AWEB-Grant DIDKey ${signed.did} ${signed.signature}`,
    "X-AWEB-Grant-ID": options.grantID,
    "X-AWEB-Timestamp": options.timestamp,
    "X-AWEB-Signed-Payload": signed.signedPayload,
    canonicalPayload: signed.canonicalPayload,
    bodySHA256: target.body_sha256
  };
}
var APIClient = class {
  constructor(baseURL, auth, standing) {
    this.baseURL = baseURL;
    this.auth = auth;
    this.standing = standing;
  }
  baseURL;
  auth;
  standing;
  eventCursorScope(presentation) {
    return JSON.stringify([
      presentation,
      this.baseURL,
      this.auth.teamID,
      this.auth.stableID.trim() || this.auth.did,
      this.auth.authMode ?? "team",
      this.auth.grantID ?? ""
    ]);
  }
  /**
   * Take the credentials of a client built from the same identity home read
   * again: a renewed certificate or grant, or the key and certificate a key
   * rotation left there. The client keeps acting as the same identity towards
   * the same server; credentials that say otherwise are refused.
   *
   * An identity with a stable id is that stable id, whatever did:key it
   * holds. An identity without one is its did:key.
   */
  renewCredentialsFrom(renewed) {
    if (renewed.baseURL !== this.baseURL) {
      throw new Error("the credentials read again name another server");
    }
    const stableID = this.auth.stableID.trim();
    const sameIdentity = renewed.auth.stableID.trim() === stableID && (stableID !== "" || renewed.auth.did === this.auth.did) && renewed.auth.teamID === this.auth.teamID && (renewed.auth.authMode ?? "team") === (this.auth.authMode ?? "team");
    if (!sameIdentity) {
      throw new Error("the credentials read again name another identity");
    }
    this.auth = renewed.auth;
  }
  hasTeamCertificateAuth(teamID) {
    return this.auth.teamID === teamID && this.auth.teamCertificateHeader.trim() !== "" && this.auth.did.trim() !== "" && this.auth.signingKey.length > 0;
  }
  // Credential availability only. The service still enforces grant validity,
  // scope and membership for the same authenticated /v1/agents read.
  hasTeamRosterAuth(teamID) {
    if (this.auth.authMode !== "grant") return this.hasTeamCertificateAuth(teamID);
    return this.auth.teamID === teamID && (this.auth.grantID || "").trim() !== "" && this.auth.did.trim() !== "" && this.auth.signingKey.length === 32;
  }
  async get(path, signal) {
    return this.request("GET", path, void 0, false, signal);
  }
  async getFresh(path) {
    return this.request("GET", path, void 0, true);
  }
  /** One member of the authenticated team by alias, read fresh by key (aweb-aegq.4.9). */
  async memberByAlias(alias) {
    return this.getFresh(`/v1/agents/by-alias/${encodeURIComponent(alias)}`);
  }
  async post(path, body, signal) {
    return this.request("POST", path, body, false, signal);
  }
  /** POST to a route that answers without a body, such as a 202. */
  async postAccepted(path, body) {
    const resp = await this.send("POST", path, body);
    await resp.body?.cancel();
  }
  async request(method, path, body, noCache = false, signal) {
    return readBoundedJSON(await this.send(method, path, body, noCache, signal));
  }
  async send(method, path, body, noCache = false, signal) {
    const bodyText = body === void 0 ? "" : JSON.stringify(body);
    const headers = {
      Accept: "application/json"
    };
    if (noCache) headers["Cache-Control"] = "no-cache";
    const init = {
      method,
      headers,
      signal: signal ? AbortSignal.any([signal, AbortSignal.timeout(3e4)]) : AbortSignal.timeout(3e4)
    };
    if (body !== void 0) headers["Content-Type"] = "application/json";
    return this.fetchSigned(path, init, body === void 0 ? void 0 : bodyText);
  }
  /**
   * Sign a request and send it. One refused for its member standing, which the
   * server does before any effect, is signed and sent once more with new
   * statements; every other failure is the caller's.
   */
  async fetchSigned(path, init, body) {
    for (let renew = false; ; renew = true) {
      const resp = await fetch(this.baseURL + path, {
        ...init,
        headers: { ...init.headers, ...await this.authHeaders(init.method, path, body ?? "", renew) },
        redirect: "error",
        ...body === void 0 ? {} : { body }
      });
      if (resp.ok) return resp;
      const text2 = await readSafeErrorExcerpt(resp).catch(() => "");
      if (!renew && this.standing && STANDING_REFUSALS.has(refusalCode(resp.status, text2))) continue;
      const retryAfter = resp.headers.get("Retry-After");
      throw new APIError(resp.status, text2, retryAfterSeconds(retryAfter), retryAfter ?? void 0);
    }
  }
  /** Open an SSE stream. Returns the raw Response for streaming. */
  async openSSE(path, signal) {
    return this.fetchSigned(path, {
      method: "GET",
      headers: { Accept: "text/event-stream", "Cache-Control": "no-cache" },
      signal
    });
  }
  async authHeaders(method, path, bodyText, renewStanding) {
    if (this.auth.authMode === "grant") {
      return this.grantAuthHeaders(method, path, bodyText);
    }
    return this.usesIdentityMessagingAuth(path) ? this.identityAuthHeaders(method, path, bodyText) : this.teamAuthHeaders(method, path, bodyText, await this.standing?.statements(renewStanding));
  }
  usesIdentityMessagingAuth(path) {
    const cleanPath = path.split("?", 1)[0] ?? path;
    return cleanPath === "/v1/messages" || cleanPath.startsWith("/v1/messages/") || cleanPath.startsWith("/v1/chat");
  }
  grantAuthHeaders(method, path, bodyText) {
    const grantID = (this.auth.grantID || "").trim();
    if (!grantID) throw new Error("grant_id is required for grant authentication");
    const signed = signIdentityGrantHeaders({ baseURL: this.baseURL, path, method, bodyText, signingKey: this.auth.signingKey, grantID, timestamp: canonicalTimestamp() });
    return {
      Authorization: signed.Authorization,
      "X-AWEB-Grant-ID": signed["X-AWEB-Grant-ID"],
      "X-AWEB-Timestamp": signed["X-AWEB-Timestamp"],
      "X-AWEB-Signed-Payload": signed["X-AWEB-Signed-Payload"]
    };
  }
  rootAuthHeaders(method, path, bodyText, claim2, value, standing) {
    const signed = signRequestHeaders({ baseURL: this.baseURL, path, method, bodyText, signingKey: this.auth.signingKey, claim: claim2, value, timestamp: canonicalTimestamp(), standing });
    return {
      Authorization: signed.Authorization,
      "X-AWEB-Timestamp": signed["X-AWEB-Timestamp"],
      "X-AWEB-Signed-Payload": signed["X-AWEB-Signed-Payload"]
    };
  }
  identityAuthHeaders(method, path, bodyText) {
    const stableID = this.auth.stableID.trim();
    const headers = this.rootAuthHeaders(method, path, bodyText, "did_aw", stableID);
    if (stableID) headers["X-AWEB-DID-AW"] = stableID;
    return headers;
  }
  teamAuthHeaders(method, path, bodyText, standing) {
    return {
      ...this.rootAuthHeaders(method, path, bodyText, "team_id", this.auth.teamID, standing),
      "X-AWID-Team-Certificate": this.auth.teamCertificateHeader
    };
  }
};
var APIError = class extends Error {
  constructor(statusCode, body, retryAfterSeconds2, retryAfter) {
    super(body ? `aweb: http ${statusCode}: ${body}` : `aweb: http ${statusCode}`);
    this.statusCode = statusCode;
    this.body = body;
    this.retryAfterSeconds = retryAfterSeconds2;
    this.retryAfter = retryAfter;
  }
  statusCode;
  body;
  retryAfterSeconds;
  retryAfter;
};
var STANDING_REFUSALS = /* @__PURE__ */ new Set(["standing_required", "standing_invalid", "standing_denied"]);
function refusalCode(status, text2) {
  if (status !== 401 && status !== 403) return "";
  try {
    return String(JSON.parse(text2).detail?.code ?? "");
  } catch {
    return "";
  }
}
function retryAfterSeconds(header) {
  return header !== null && /^\d+$/.test(header.trim()) ? Number(header.trim()) : void 0;
}

// packages/channel-core/src/api/user_agent.ts
function nameRequests(userAgent) {
  const send = globalThis.fetch;
  globalThis.fetch = (input, init) => {
    const headers = new Headers(init?.headers ?? (input instanceof Request ? input.headers : void 0));
    headers.set("User-Agent", userAgent);
    return send(input, { ...init, headers });
  };
}

// packages/channel-core/src/presence.ts
var PRESENCE_HEARTBEAT_INTERVAL_MS = 5 * 60 * 1e3;
function startPresenceHeartbeat(client, signal, log = () => {
}) {
  if (signal.aborted) return () => {
  };
  const request = new AbortController();
  const beat = () => {
    if (request.signal.aborted) return;
    void client.post("/v1/agents/heartbeat", void 0, request.signal).catch((error) => {
      if (!request.signal.aborted) log(`presence heartbeat failed: ${String(error)}`);
    });
  };
  const timer = setInterval(beat, PRESENCE_HEARTBEAT_INTERVAL_MS);
  timer.unref?.();
  const stop = () => {
    clearInterval(timer);
    request.abort();
    signal.removeEventListener("abort", stop);
  };
  signal.addEventListener("abort", stop, { once: true });
  beat();
  return stop;
}

// packages/channel-core/src/receive.ts
var import_proper_lockfile = __toESM(require_proper_lockfile(), 1);

// packages/channel-core/src/api/stream_policy.ts
var STREAM_PLANNED_CLOSE_MIN_MS = 3 * 6e4 + 3e4;
var STREAM_PLANNED_CLOSE_MAX_MS = 4 * 6e4;
var STREAM_RETRY_DELAY_MIN_MS = 1e3;
var STREAM_RETRY_DELAY_MAX_MS = 15e3;
var STREAM_REFUSED_DELAY_MIN_MS = 6e4;
var STREAM_REFUSED_DELAY_MAX_MS = 15 * 6e4;
var STREAM_RETRY_AFTER_MAX_MS = 5 * 6e4;
var STREAM_SILENCE_LIMIT_MS = 75e3;
var EventStreamClosedError = class extends Error {
  constructor(event, detail) {
    super(`agent event stream closed: ${detail}`);
    this.event = event;
    this.detail = detail;
  }
  event;
  detail;
  /** verification_unavailable says the server could not check the grant. */
  get retryable() {
    return this.event === "verification_unavailable";
  }
};
function classifyStreamFailure(error) {
  if (error instanceof APIError) {
    const status = error.statusCode;
    const cause = String(status);
    if (status === 408 || status === 409 || status === 425 || status === 429) return { kind: "transient", cause };
    return { kind: status >= 400 && status < 500 ? "refused" : "transient", cause };
  }
  if (error instanceof EventStreamClosedError) {
    return { kind: error.retryable ? "transient" : "refused", cause: error.event };
  }
  return { kind: "transient", cause: "" };
}
var WEEKDAY = "(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)";
var MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
var MONTH = `(${MONTHS.join("|")})`;
var CLOCK = "(\\d{2}):(\\d{2}):(\\d{2})";
var IMF_FIXDATE = new RegExp(`^${WEEKDAY}, (\\d{2}) ${MONTH} (\\d{4}) ${CLOCK} GMT$`);
var RFC850_DATE = new RegExp(`^(?:Mon|Tues|Wednes|Thurs|Fri|Satur|Sun)day, (\\d{2})-${MONTH}-(\\d{2}) ${CLOCK} GMT$`);
var ASCTIME_DATE = new RegExp(`^${WEEKDAY} ${MONTH} ([ \\d]\\d) ${CLOCK} (\\d{4})$`);
function parseHTTPDate(value) {
  let day, month, year, hours, minutes, seconds;
  let match = IMF_FIXDATE.exec(value);
  if (match) {
    [, day, month, , hours, minutes, seconds] = match;
    year = Number(match[3]);
  } else if (match = RFC850_DATE.exec(value)) {
    [, day, month, , hours, minutes, seconds] = match;
    year = Number(match[3]) + (Number(match[3]) >= 69 ? 1900 : 2e3);
  } else if (match = ASCTIME_DATE.exec(value)) {
    [, month, day, hours, minutes, seconds] = match;
    year = Number(match[6]);
  } else {
    return void 0;
  }
  const at = new Date(Date.UTC(year, MONTHS.indexOf(month), Number(day), Number(hours), Number(minutes), Number(seconds)));
  const exact = at.getUTCDate() === Number(day) && at.getUTCHours() === Number(hours) && at.getUTCMinutes() === Number(minutes) && at.getUTCSeconds() === Number(seconds);
  return exact ? at.getTime() : void 0;
}
function retryAfterMs(error, now) {
  const header = error instanceof APIError ? (error.retryAfter || "").trim() : "";
  if (!header) return 0;
  let wait = STREAM_RETRY_AFTER_MAX_MS;
  if (/^\d+$/.test(header)) {
    const seconds = Number(header);
    if (seconds < STREAM_RETRY_AFTER_MAX_MS / 1e3) wait = seconds * 1e3;
  } else {
    const at = parseHTTPDate(header);
    if (at !== void 0) wait = at - now;
  }
  return Math.min(Math.max(wait, 0), STREAM_RETRY_AFTER_MAX_MS);
}
var StreamPolicy = class {
  now;
  random;
  retryDelay = STREAM_RETRY_DELAY_MIN_MS;
  refusedDelay = STREAM_REFUSED_DELAY_MIN_MS;
  refusedCause;
  inRefusalEpisode = false;
  constructor(config = {}) {
    this.now = config.now ?? Date.now;
    this.random = config.random ?? Math.random;
  }
  /** Whether the stream is quarantined. */
  get refused() {
    return this.refusedCause !== void 0;
  }
  /**
   * Starts a connection attempt and draws its planned close. onConfirm is
   * called once if the stream is confirmed live, with the cause of the
   * quarantine that confirmation ended or "".
   */
  connect(onConfirm = () => {
  }) {
    const plannedIn = STREAM_PLANNED_CLOSE_MIN_MS + Math.floor(this.random() * (STREAM_PLANNED_CLOSE_MAX_MS - STREAM_PLANNED_CLOSE_MIN_MS));
    const attempt = {
      now: this.now,
      confirmed: () => this.confirmed(),
      served: () => this.served(),
      failed: (kind, cause, error) => this.failed(kind, cause, error)
    };
    return new StreamConnection(attempt, this.now() + plannedIn, this.refused, onConfirm);
  }
  /** Draws a wait uniformly between half of delay and all of it. */
  jittered(delay) {
    const half = delay / 2;
    return half + Math.floor(this.random() * (delay - half));
  }
  /**
   * Records that a stream is streaming: its first event or heartbeat has been
   * read, the opening connected event included. The transient delay returns to
   * its start and the refused state ends. It returns the cause of the refusal
   * it ended, or "".
   *
   * The refused delay is left where it is: the server writes its heartbeat and
   * the connected event before it checks the grant, so it can accept the open,
   * send both and then refuse, every time. If either reset the delay, that
   * stream would be retried once a minute for ever.
   */
  confirmed() {
    this.retryDelay = STREAM_RETRY_DELAY_MIN_MS;
    const ended = this.refusedCause ?? "";
    this.refusedCause = void 0;
    return ended;
  }
  /**
   * Records that the server is serving this caller: an event other than the
   * opening connected event was read, or an open connection reached its
   * planned close. The refused delay returns to its start and the refusal
   * episode, if there is one, ends (§4, §8).
   */
  served() {
    this.refusedDelay = STREAM_REFUSED_DELAY_MIN_MS;
    this.inRefusalEpisode = false;
  }
  /**
   * Records a failure and decides the wait before the next attempt.
   *
   * A quarantine holds until a stream is confirmed, so a transient failure
   * inside one keeps the quarantine's pace and its cause.
   */
  failed(kind, cause, error) {
    const now = this.now();
    let enteredRefused = false;
    let startedRefusalEpisode = false;
    if (kind === "refused") {
      enteredRefused = !this.refused;
      startedRefusalEpisode = !this.inRefusalEpisode;
      this.inRefusalEpisode = true;
      this.refusedCause = cause;
    }
    let delay;
    if (this.refusedCause !== void 0) {
      kind = "refused";
      cause = this.refusedCause;
      delay = this.refusedDelay;
      this.refusedDelay = Math.min(delay * 2, STREAM_REFUSED_DELAY_MAX_MS);
    } else {
      delay = this.retryDelay;
      this.retryDelay = Math.min(delay * 2, STREAM_RETRY_DELAY_MAX_MS);
    }
    const waitMs = retryAfterMs(error, now) + this.jittered(delay);
    return { kind, cause, error, waitMs, nextAttemptAt: now + waitMs, enteredRefused, startedRefusalEpisode };
  }
};
var StreamConnection = class {
  constructor(attempt, plannedCloseAt, reloadsCredentials, onConfirm) {
    this.attempt = attempt;
    this.plannedCloseAt = plannedCloseAt;
    this.reloadsCredentials = reloadsCredentials;
    this.onConfirm = onConfirm;
  }
  attempt;
  plannedCloseAt;
  reloadsCredentials;
  onConfirm;
  isOpen = false;
  isConfirmed = false;
  /** The open was answered with a stream. */
  opened() {
    this.isOpen = true;
  }
  /** A heartbeat comment was read: the stream is streaming (§3). */
  comment() {
    if (this.isConfirmed) return;
    this.isConfirmed = true;
    this.onConfirm(this.attempt.confirmed());
  }
  /**
   * An event was read. Any event confirms the stream. An event other than the
   * opening connected event also shows the server is serving this caller,
   * which returns the refused delay to its start and ends a refusal episode;
   * connected does not, because the server sends it before it checks the
   * grant.
   */
  event(type2) {
    this.comment();
    if (type2 !== "connected") this.attempt.served();
  }
  /**
   * The connection closed itself at its planned close. An open stream that
   * lasted until then was served, which returns the refused delay to its
   * start and ends a refusal episode; an attempt that was still opening was
   * not.
   */
  reachedPlannedClose() {
    if (this.isOpen) this.attempt.served();
    return {
      kind: "planned_close",
      cause: "",
      waitMs: 0,
      nextAttemptAt: this.attempt.now(),
      enteredRefused: false,
      startedRefusalEpisode: false
    };
  }
  /**
   * The attempt ended by something other than its own planned close. error is
   * what the open or the reading of the stream failed with; it is absent when
   * the server ended the stream without an error.
   */
  ended(error) {
    if (error === void 0 && this.isOpen && this.attempt.now() >= Math.floor(this.plannedCloseAt / 1e3) * 1e3) {
      return this.reachedPlannedClose();
    }
    const { kind, cause } = classifyStreamFailure(error);
    return this.attempt.failed(kind, cause, error);
  }
};

// packages/channel-core/src/event_cursor.ts
var import_proper_lockfile2 = __toESM(require_proper_lockfile(), 1);
import { createHash as createHash3, randomUUID } from "node:crypto";
import { mkdir, open, readFile, rename, rm } from "node:fs/promises";
import { dirname } from "node:path";
var MAX_EVENT_CURSOR_LENGTH = 8192;
var EventCursor = class {
  constructor(deliveryPath, scope, log) {
    this.deliveryPath = deliveryPath;
    this.scope = scope;
    this.log = log;
  }
  deliveryPath;
  scope;
  log;
  path = "";
  current = "";
  applied = Promise.resolve(true);
  writing = Promise.resolve();
  stream = new AbortController();
  /**
   * Aborts when the next connection is about to open. The replay brings back
   * what this connection's deliveries leave, so none of them waits past this.
   */
  get streamEnd() {
    return this.stream.signal;
  }
  async resume(signal) {
    this.stream.abort();
    this.stream = new AbortController();
    await this.applied;
    await this.writing;
    signal.throwIfAborted();
    const suffix = createHash3("sha256").update(this.scope()).digest("hex");
    const path = `${this.deliveryPath}.cursor-${suffix}`;
    const current = await this.read(path);
    signal.throwIfAborted();
    this.applied = Promise.resolve(true);
    this.path = path;
    this.current = current;
    return current;
  }
  track(delivery) {
    this.applied = Promise.all([this.applied, delivery]).then(
      ([previous, delivered]) => previous && delivered
    );
  }
  checkpoint(cursor) {
    const prefix = this.applied;
    this.writing = this.writing.then(async () => {
      if (!await prefix || cursor === this.current) return;
      const saved = await this.write(cursor);
      if (saved) this.current = cursor;
    }).catch(() => {
      this.log("aweb: could not save the event cursor; the last saved position will be replayed");
    });
  }
  flush() {
    return this.writing;
  }
  async read(path) {
    let value;
    try {
      value = await readFile(path, "utf-8");
    } catch (error) {
      if (error.code === "ENOENT") return "";
      throw error;
    }
    if (value.length > 0 && value.length <= MAX_EVENT_CURSOR_LENGTH) return value;
    this.log("aweb: invalid saved event cursor; requesting a fresh snapshot");
    return "";
  }
  async write(cursor) {
    await mkdir(dirname(this.path), { recursive: true, mode: 448 });
    const release = await (0, import_proper_lockfile2.lock)(this.path, { realpath: false, retries: 2 });
    try {
      if (await this.read(this.path) !== this.current) return false;
      const temporary = `${this.path}.${randomUUID()}.tmp`;
      const file = await open(temporary, "wx", 384);
      try {
        try {
          await file.writeFile(cursor, "utf-8");
          await file.sync();
        } finally {
          await file.close();
        }
        await rename(temporary, this.path);
        if (process.platform !== "win32") {
          const parent = await open(dirname(this.path), "r");
          try {
            await parent.sync();
          } finally {
            await parent.close();
          }
        }
      } catch (error) {
        await rm(temporary, { force: true }).catch(() => {
        });
        throw error;
      }
      return true;
    } finally {
      await release();
    }
  }
};

// packages/channel-core/src/api/events.ts
var EVENT_STREAM_INACTIVITY_MS = STREAM_SILENCE_LIMIT_MS;
async function* streamAgentEvents(client, signal, onState = () => {
}, onEvent = () => {
}, observer, options = {}) {
  const policy = new StreamPolicy({ random: options.random });
  let connectedOnce = false;
  let disconnected = false;
  while (!signal.aborted) {
    const connection = policy.connect((endedRefusal) => {
      if (endedRefusal) onState({ state: "reconnected", endedRefusal });
      else if (disconnected) onState({ state: "reconnected" });
      else if (!connectedOnce) onState({ state: "connected" });
      disconnected = false;
      connectedOnce = true;
    });
    const openedAt = Date.now();
    const deadline = new Date(connection.plannedCloseAt).toISOString();
    const attemptAbort = new AbortController();
    let deadlineReached = false;
    const abortAttempt = () => attemptAbort.abort(signal.reason);
    signal.addEventListener("abort", abortAttempt, { once: true });
    const deadlineTimer = setTimeout(() => {
      deadlineReached = true;
      attemptAbort.abort(new Error("event stream local deadline reached"));
    }, connection.plannedCloseAt - openedAt);
    const finishAttempt = () => {
      clearTimeout(deadlineTimer);
      signal.removeEventListener("abort", abortAttempt);
    };
    let resp;
    let failed = false;
    let failure;
    try {
      if (connection.reloadsCredentials && options.reloadCredentials) {
        await untilAborted(options.reloadCredentials(attemptAbort.signal), attemptAbort.signal);
      }
      let path = `/v1/events/stream?deadline=${encodeURIComponent(deadline)}`;
      if (options.cursor) {
        const after = await untilAborted(options.cursor.resume(attemptAbort.signal), attemptAbort.signal);
        path += `&after=${encodeURIComponent(after)}`;
      }
      resp = await client.openSSE(path, attemptAbort.signal);
      connection.opened();
      try {
        for await (const { event, cursor } of parseSSEResponse(resp, attemptAbort.signal, !!options.cursor, () => {
          try {
            observer?.onRead(openedAt, Date.now());
          } catch {
          }
        }, () => connection.comment())) {
          if (event) {
            connection.event(event.type);
            try {
              onEvent(event);
            } catch {
            }
            yield event;
          } else {
            connection.comment();
          }
          if (cursor) options.cursor?.checkpoint(cursor);
        }
      } finally {
        try {
          await observer?.onClose();
        } catch {
        }
      }
    } catch (err2) {
      failed = true;
      failure = err2 ?? new Error("event stream failed");
    } finally {
      finishAttempt();
      resp?.body?.cancel().catch(() => {
      });
    }
    if (signal.aborted) return;
    let end2;
    if (deadlineReached) end2 = connection.reachedPlannedClose();
    else end2 = connection.ended(failed ? failure : void 0);
    if (end2.kind === "planned_close") continue;
    if (end2.kind === "refused") {
      if (end2.enteredRefused) {
        onState({
          state: "refused",
          cause: end2.cause,
          retryInMs: end2.waitMs,
          nextAttemptAt: end2.nextAttemptAt,
          ...end2.error instanceof EventStreamClosedError ? { detail: end2.error.detail } : {},
          ...end2.startedRefusalEpisode ? { startsEpisode: true } : {}
        });
      }
    } else if (!disconnected) {
      disconnected = true;
      onState({
        state: "disconnected",
        cause: failed ? streamErrorCause(end2.error) : "connection closed",
        retryInMs: end2.waitMs,
        nextAttemptAt: end2.nextAttemptAt
      });
    }
    await sleep(end2.waitMs, signal);
  }
}
function untilAborted(work, signal) {
  return new Promise((resolve2, reject) => {
    const onAbort = () => reject(signal.reason);
    if (signal.aborted) {
      work.catch(() => {
      });
      onAbort();
      return;
    }
    signal.addEventListener("abort", onAbort, { once: true });
    work.then(resolve2, reject).finally(() => signal.removeEventListener("abort", onAbort));
  });
}
async function* parseSSEResponse(resp, signal, cursorMode, onRead = () => {
}, onComment = () => {
}) {
  const reader = resp.body?.getReader();
  if (!reader) return;
  const decoder = new TextDecoder();
  let buffer = "";
  let currentEvent = "";
  let dataLines = [];
  try {
    while (!signal.aborted) {
      const { done, value } = await readWithInactivity(reader, signal);
      if (done) break;
      if (value?.byteLength) onRead();
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split("\n");
      buffer = lines.pop() || "";
      for (const rawLine of lines) {
        const line = rawLine.replace(/\r$/, "");
        if (line === "") {
          if (currentEvent || dataLines.length > 0) {
            const frame = parseStreamFrame(currentEvent, dataLines.join("\n"), cursorMode);
            if (frame) yield frame;
            currentEvent = "";
            dataLines = [];
          }
          continue;
        }
        if (line.startsWith(":")) {
          onComment();
          continue;
        }
        if (line.startsWith("event:")) {
          currentEvent = line.slice(6).trim();
        } else if (line.startsWith("data:")) {
          dataLines.push(line.slice(5).trim());
        }
      }
    }
  } finally {
    reader.releaseLock();
  }
}
function parseStreamFrame(name, data, cursorMode) {
  const event = parseAgentEvent(name, data);
  if (!cursorMode) return event ? { event } : null;
  if (name === "message_draft") return null;
  let payload;
  try {
    payload = JSON.parse(data);
  } catch {
    throw new Error("invalid event stream frame");
  }
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new Error("invalid event stream frame");
  }
  const { cursor, recipient_key, seq: seq2, ...presentation } = payload;
  if (cursor !== void 0 && (typeof cursor !== "string" || !cursor || cursor.length > MAX_EVENT_CURSOR_LENGTH)) {
    throw new Error("invalid event stream cursor");
  }
  if (name === "cursor") {
    if (!cursor) throw new Error("event stream checkpoint has no cursor");
    return { cursor };
  }
  if (!event) {
    if (cursor !== void 0 || recipient_key !== void 0 || seq2 !== void 0) {
      throw new Error("unsupported sequenced event");
    }
    return null;
  }
  return { event: { ...presentation, type: event.type }, cursor };
}
function readWithInactivity(reader, signal) {
  return new Promise((resolve2, reject) => {
    let settled = false;
    let timer;
    const cleanup = () => {
      if (timer) clearTimeout(timer);
      signal.removeEventListener("abort", onAbort);
    };
    const settle = (action) => {
      if (settled) return;
      settled = true;
      cleanup();
      action();
    };
    const cancelReader = (reason) => {
      void reader.cancel(reason).catch(() => {
      });
    };
    const onAbort = () => {
      cancelReader(signal.reason);
      const error = signal.reason instanceof Error ? signal.reason : new DOMException("The operation was aborted", "AbortError");
      settle(() => reject(error));
    };
    signal.addEventListener("abort", onAbort, { once: true });
    if (signal.aborted) {
      onAbort();
      return;
    }
    timer = setTimeout(() => {
      const error = new Error("event stream heartbeat timed out");
      cancelReader(error);
      settle(() => reject(error));
    }, EVENT_STREAM_INACTIVITY_MS);
    reader.read().then(
      (result) => settle(() => resolve2(result)),
      (error) => settle(() => reject(error))
    );
  });
}
var KNOWN_TYPES = /* @__PURE__ */ new Set([
  "connected",
  "mail_message",
  "chat_message",
  "control_pause",
  "control_resume",
  "control_interrupt",
  "app_event",
  "error",
  "actionable_mail",
  "actionable_chat",
  "actionable_room_post",
  "room_post"
]);
var AUTHORITY_TERMINAL_TYPES = /* @__PURE__ */ new Set([
  "grant_expired",
  "grant_revoked",
  "grant_subject_inactive",
  "grant_issuer_revoked",
  "team_membership_not_current",
  "verification_unavailable"
]);
function parseAgentEvent(eventName, data) {
  eventName = eventName.trim();
  if (!eventName) return null;
  if (AUTHORITY_TERMINAL_TYPES.has(eventName)) {
    let detail = eventName;
    try {
      const payload = JSON.parse(data);
      if (typeof payload?.detail === "string" && payload.detail.trim()) detail = payload.detail.trim();
    } catch {
    }
    if (eventName === "verification_unavailable") detail = "identity grant verification unavailable; retry";
    throw new EventStreamClosedError(eventName, detail);
  }
  if (!KNOWN_TYPES.has(eventName)) return null;
  if (eventName === "actionable_mail") eventName = "mail_message";
  if (eventName === "actionable_chat") eventName = "chat_message";
  if (eventName === "actionable_room_post") eventName = "room_post";
  try {
    const payload = JSON.parse(data);
    return { ...payload, type: eventName };
  } catch {
    return { type: eventName };
  }
}
function formatEventStreamState(state) {
  if (state.state === "connected") return "aweb: event stream connected";
  if (state.state === "reconnected") {
    return state.endedRefusal ? `aweb: event stream accepted again (was refused: ${state.endedRefusal})` : "aweb: event stream reconnected";
  }
  if (state.state === "refused") {
    const refusal2 = state.detail ? `${state.cause} (${state.detail})` : state.cause;
    return `aweb: event stream refused: ${refusal2}, next try ${localClockTime(state.nextAttemptAt ?? Date.now())}`;
  }
  const seconds = Math.max(1, Math.round((state.retryInMs || 0) / 1e3));
  return `aweb: event stream disconnected (${state.cause || "connection failed"}) \u2014 retrying in ${seconds}s`;
}
function localClockTime(at) {
  const time = new Date(at);
  return `${String(time.getHours()).padStart(2, "0")}:${String(time.getMinutes()).padStart(2, "0")}`;
}
function streamErrorCause(err2) {
  if (err2 instanceof EventStreamClosedError) return err2.message;
  if (err2 instanceof APIError) return `http ${err2.statusCode}`;
  const error = err2 instanceof Error ? err2 : void 0;
  const nested = error?.cause;
  const code = typeof nested?.code === "string" ? nested.code.toUpperCase() : "";
  const detail = [error?.message, typeof nested?.message === "string" ? nested.message : ""].filter(Boolean).join(": ").toLowerCase();
  if (code === "ENOTFOUND" || code === "EAI_AGAIN" || detail.includes("getaddrinfo")) return "DNS lookup failed";
  if (code === "ECONNREFUSED" || detail.includes("connection refused")) return "connection refused";
  if (code === "ETIMEDOUT" || detail.includes("timed out") || detail.includes("timeout")) return "connection timed out";
  if (code === "CERT_HAS_EXPIRED") return "the service's certificate has expired";
  if (code.startsWith("CERT_") || detail.includes("certificate")) return "the service's certificate is not trusted";
  if (detail.includes("tls")) return "TLS connection failed";
  if (detail.includes("network") || detail.includes("fetch failed")) return "network unavailable";
  if (detail.includes("terminated") || detail.includes("closed")) return "connection closed";
  return "connection failed";
}
function sleep(ms, signal) {
  return new Promise((resolve2) => {
    if (signal.aborted) {
      resolve2();
      return;
    }
    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal.removeEventListener("abort", onAbort);
      resolve2();
    };
    const onAbort = () => finish();
    const timer = setTimeout(finish, ms);
    signal.addEventListener("abort", onAbort, { once: true });
    if (signal.aborted) finish();
  });
}

// packages/channel-core/src/identity/encrypted.ts
import { createHash as createHash4 } from "node:crypto";

// packages/channel-core/src/identity/base64.ts
var RAW_STD_BASE64 = /^[A-Za-z0-9+/]*$/;
function decodeRawStdBase64(value) {
  value = value.replace(/[\r\n]/g, "");
  if (!RAW_STD_BASE64.test(value)) {
    throw new Error("illegal base64 data: expected unpadded standard alphabet");
  }
  if (value.length % 4 === 1) {
    throw new Error("illegal base64 data: truncated final quantum");
  }
  const binary2 = atob(value);
  const bytes = new Uint8Array(binary2.length);
  for (let i = 0; i < binary2.length; i += 1) bytes[i] = binary2.charCodeAt(i);
  return bytes;
}
function decodeRawURLBase64(value) {
  if (!/^[A-Za-z0-9_-]*$/.test(value) || value.length % 4 === 1) throw new Error("invalid unpadded base64url");
  const raw = Buffer.from(value, "base64url");
  if (raw.toString("base64url") !== value) throw new Error("noncanonical base64url");
  return new Uint8Array(raw);
}

// packages/channel-core/src/identity/signing.ts
var verificationStatuses = {
  verified: "trusted",
  verified_legacy: "trusted",
  verified_custodial: "trusted",
  unverified: "shown",
  verification_stale: "shown",
  pin_conflict: "shown",
  failed: "withheld",
  identity_mismatch: "withheld"
};
function isKnownVerificationStatus(status) {
  return Object.hasOwn(verificationStatuses, status);
}
function isTrustedVerificationStatus(status) {
  return !!status && isKnownVerificationStatus(status) && verificationStatuses[status] === "trusted";
}
function withholdsMessageContent(status) {
  if (!status || status === "unknown") return false;
  return !isKnownVerificationStatus(status) || verificationStatuses[status] === "withheld";
}
function canonicalJSON(env) {
  const fields = [
    ["body", env.body],
    ["from", env.from],
    ["from_did", env.from_did],
    ["subject", env.subject],
    ["timestamp", env.timestamp],
    ["to", env.to],
    ["to_did", env.to_did],
    ["type", env.type]
  ];
  if (env.from_stable_id) fields.push(["from_stable_id", env.from_stable_id]);
  if (env.conversation_id) fields.push(["conversation_id", env.conversation_id]);
  if (env.message_id) fields.push(["message_id", env.message_id]);
  if (env.to_stable_id) fields.push(["to_stable_id", env.to_stable_id]);
  return canonicalStringObject(fields);
}
function b64Decode(s) {
  return decodeRawStdBase64(s);
}
async function verifyMessage(env) {
  if (!env.from_did || !env.signature) {
    return "unverified";
  }
  if (env.signing_key_id && env.signing_key_id !== env.from_did) {
    return "failed";
  }
  if (!env.from_did.startsWith("did:key:z")) {
    return "unverified";
  }
  let publicKey;
  try {
    publicKey = extractPublicKey(env.from_did);
  } catch {
    return "failed";
  }
  try {
    const sigBytes = b64Decode(env.signature);
    const payload = canonicalJSON(env);
    const valid = verifyBytes({
      signature: sigBytes,
      message: new TextEncoder().encode(payload),
      publicKey
    });
    return valid ? "verified" : "failed";
  } catch {
    return "failed";
  }
}
async function verifySignedPayload(signedPayload, signatureB64, fromDID, signingKeyID) {
  if (!fromDID || !signatureB64 || !signedPayload) {
    return "unverified";
  }
  if (signingKeyID && signingKeyID !== fromDID) {
    return "failed";
  }
  if (!fromDID.startsWith("did:key:z")) {
    return "unverified";
  }
  let publicKey;
  try {
    publicKey = extractPublicKey(fromDID);
  } catch {
    return "failed";
  }
  try {
    const sigBytes = b64Decode(signatureB64);
    const valid = verifyBytes({
      signature: sigBytes,
      message: new TextEncoder().encode(signedPayload),
      publicKey
    });
    return valid ? "verified" : "failed";
  } catch {
    return "failed";
  }
}
function signedPayloadConversationStatus(signedPayload, conversationID) {
  const expected = (conversationID || "").trim();
  if (!expected) return "verified";
  try {
    const payload = JSON.parse(signedPayload);
    if (payload === null) return "failed";
    const conversationID2 = typeof payload === "object" && "conversation_id" in payload ? payload.conversation_id : void 0;
    if (conversationID2 === expected) return "verified";
    if (conversationID2 === void 0 || conversationID2 === "") {
      return "verified_legacy";
    }
    return "failed";
  } catch {
    return "failed";
  }
}

// packages/channel-core/src/identity/encrypted.ts
function isEncryptedMessage(msg) {
  return msg.content_mode === "encrypted_v2" || msg.message_version === 2 || msg.encrypted_envelope != null;
}
function messageRowForm(msg) {
  if (!isEncryptedMessage(msg)) return "plaintext";
  return msg.content_mode === "encrypted_v2" && !msg.signed_payload && !msg.signature ? "encrypted" : "refused";
}
var openedStatuses = [
  "verified",
  "verified_legacy",
  "verified_custodial",
  "unverified",
  "verification_stale",
  "identity_mismatch"
];
function wasOpened(decrypted) {
  return !!decrypted && typeof decrypted.body === "string" && openedStatuses.includes(decrypted.verification_status);
}
function object(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("expected object");
  return value;
}
function text(value) {
  if (value === void 0) return "";
  if (typeof value !== "string") throw new Error("expected string");
  return value;
}
function canonicalEncryptedJSON(value) {
  return canonicalJSONValue(value, "unsupported encrypted envelope value");
}
function optionalStrings(value, keys) {
  for (const key of keys) {
    if (value[key] === void 0) continue;
    const normalized = text(value[key]).trim();
    if (normalized) value[key] = normalized;
    else delete value[key];
  }
}
function envelopeForSignature(value) {
  const envelope = structuredClone(object(value));
  optionalStrings(envelope, ["reply_to_message_id"]);
  const identityKeys = ["address", "did", "stable_id", "team_id", "encryption_key_id"];
  optionalStrings(object(envelope.from), identityKeys);
  if (!Array.isArray(envelope.recipients) || !Array.isArray(envelope.key_wraps)) throw new Error("missing recipient proof");
  for (const ref of envelope.recipients) optionalStrings(object(ref), [...identityKeys, "wrap_id"]);
  optionalStrings(object(envelope.routing), ["to", "to_did", "to_stable_id", "delivery_origin", "sender_observed_inbound_mode"]);
  optionalStrings(object(envelope.crypto), ["ciphertext_hash"]);
  for (const wrap of envelope.key_wraps) optionalStrings(object(wrap), ["recipient_stable_id", "recipient_did", "recipient_address", "sender_stable_id"]);
  if (envelope.sender_encryption_key === null) delete envelope.sender_encryption_key;
  if (envelope.sender_encryption_key !== void 0) {
    const key = object(envelope.sender_encryption_key);
    for (const field of ["identity_stable_id", "previous_encryption_key_id"]) if (key[field] === null) delete key[field];
    optionalStrings(key, ["identity_stable_id", "previous_encryption_key_id", "custody"]);
    for (const field of ["operation", "version", "identity_did", "encryption_key_id", "encryption_public_key", "algorithm", "created_at", "not_before", "expires_at", "signature"]) {
      key[field] = text(key[field]).trim();
    }
  }
  return envelope;
}
var hash = (value) => `sha256:${createHash4("sha256").update(value).digest("base64").replace(/=+$/, "")}`;
function confirms(signer, row) {
  const named2 = row.did ? row.did === signer.did || row.did === signer.stableID : !!row.stableID && row.stableID === signer.stableID;
  const differs = (given, signed) => !!given && !!signed && given !== signed;
  if (!named2 || differs(row.stableID, signer.stableID) || differs(row.address, signer.address)) return void 0;
  return {
    did: signer.did,
    // A row may give the stable ID in the place of its DID.
    stableID: signer.stableID === row.stableID || signer.stableID === row.did ? signer.stableID : "",
    address: signer.address === row.address ? signer.address : ""
  };
}
async function verifyDecryptedMessage(fetched, decrypted, kind, conversationID, self) {
  try {
    const envelope = envelopeForSignature(decrypted.encrypted_envelope);
    if (canonicalEncryptedJSON(envelope) !== canonicalEncryptedJSON(envelopeForSignature(fetched.encrypted_envelope))) return;
    if (envelope.message_version !== 2 || envelope.envelope_type !== "aweb.e2ee.message" || envelope.kind !== kind) return;
    if (!text(envelope.message_id) || envelope.message_id !== fetched.message_id || envelope.message_id !== decrypted.message_id) return;
    if (!text(envelope.conversation_id) || envelope.conversation_id !== conversationID || envelope.conversation_id !== decrypted.conversation_id) return;
    if (fetched.conversation_id && fetched.conversation_id !== envelope.conversation_id) return;
    const from = object(envelope.from);
    const did = text(from.did);
    const stable = text(from.stable_id);
    const address = text(from.address);
    if (!did || envelope.signing_key_id !== did) return;
    const { signature, ...signed } = envelope;
    if (await verifySignedPayload(canonicalEncryptedJSON(signed), text(signature), did, text(envelope.signing_key_id)) !== "verified") return;
    const crypto = object(envelope.crypto);
    if (crypto.suite !== "aweb-e2ee-v2.x25519-hkdf-sha256-aes256gcm-ed25519") return;
    const ciphertext = decodeRawStdBase64(text(envelope.ciphertext));
    if (crypto.ciphertext_size !== ciphertext.length || crypto.ciphertext_hash !== hash(ciphertext)) return;
    if (!Array.isArray(envelope.key_wraps) || crypto.key_wraps_hash !== hash(canonicalEncryptedJSON(envelope.key_wraps))) return;
    if (!Array.isArray(envelope.recipients)) return;
    const recipients = envelope.recipients.map(object);
    const recipient = recipients.find((ref) => self.stableID && text(ref.stable_id) ? ref.stable_id === self.stableID : !!self.did && ref.did === self.did);
    if (!recipient) return;
    const recipientDID = text(recipient.did);
    const recipientStable = text(recipient.stable_id);
    if (decrypted.from_did !== did) return;
    const didMatches = (observed, key, stableID) => !observed || observed === key || !!stableID && observed === stableID;
    for (const projection of [fetched, decrypted]) {
      if (!didMatches(projection.to_did, recipientDID, recipientStable)) return;
      if (projection.to_stable_id && projection.to_stable_id !== recipientStable) return;
    }
    return {
      from_did: did,
      from_stable_id: stable,
      signed_from: address,
      signed_from_team_id: text(from.team_id),
      to_did: recipientDID,
      to_stable_id: recipientStable
    };
  } catch {
    return;
  }
}

// packages/channel-core/src/identity/signed_display.ts
function claims(signedPayload) {
  try {
    const parsed = JSON.parse(signedPayload);
    return parsed !== null && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}
function signedClaimsEqual(signedPayload, displayed) {
  const signed = claims(signedPayload);
  if (!signed) return false;
  return Object.entries(displayed).every(([name, shown]) => signed[name] === shown);
}
function signsAnotherSenderID(signedPayload, stableID) {
  const signed = signedPayload ? claims(signedPayload)?.from_stable_id : void 0;
  return !!signed && signed !== stableID;
}
function signedDisplayMatches(signedPayload, displayed) {
  const signed = claims(signedPayload);
  return signed !== null && everyClaimMatches(signed, displayed);
}
function signedMailDisplayMatches(signedPayload, displayed, reader) {
  const signed = claims(signedPayload);
  if (!signed) return false;
  const recipient = displayed.to_did ?? "";
  const readerIsRecipient = recipient !== "" && (recipient === reader.did || recipient === reader.stableID);
  if (readerIsRecipient && signed.to_did === "" && !("to_stable_id" in signed)) {
    const { to_did: _recipient, ...rest } = displayed;
    return everyClaimMatches(signed, rest);
  }
  return everyClaimMatches(signed, displayed);
}
var REQUIRED_MESSAGE_CLAIMS = /* @__PURE__ */ new Set(["type", "body", "from_did", "subject"]);
function everyClaimMatches(signed, displayed) {
  for (const [name, value] of Object.entries(displayed)) {
    if (!(name in signed)) {
      if (REQUIRED_MESSAGE_CLAIMS.has(name)) return false;
      continue;
    }
    const shown = value ?? "";
    const claim2 = signed[name];
    if (typeof claim2 !== "string") return false;
    if (claim2 === shown) continue;
    if (stableIdentityStandsFor(signed, name, shown, claim2, displayed)) continue;
    return false;
  }
  return true;
}
function stableIdentityStandsFor(signed, name, shown, claim2, displayed) {
  if (name !== "from_did" && name !== "to_did") return false;
  if (!shown.startsWith("did:aw:")) return false;
  const stable = signed[name === "from_did" ? "from_stable_id" : "to_stable_id"];
  if (claim2.startsWith("did:key:")) return stable === shown;
  return name === "to_did" && claim2 === "" && stable === shown && typeof signed.conversation_id === "string" && signed.conversation_id !== "" && signed.conversation_id === (displayed.conversation_id ?? "");
}

// packages/channel-core/src/api/mail.ts
async function fetchUnreadPage(client, limit, cursor, log, reader, signal) {
  const params = new URLSearchParams({ unread_only: "true", limit: String(limit) });
  if (cursor) params.set("cursor", cursor);
  const page = await readInbox(client, params, log, reader, signal);
  return { messages: page.messages, next: page.has_more && page.next_cursor || void 0 };
}
async function fetchInbox(client, unreadOnly = true, limit = 50, messageID, log = (message) => console.error(message), reader = { did: "", stableID: "" }, signal) {
  const params = new URLSearchParams();
  if (unreadOnly) params.set("unread_only", "true");
  if (limit > 0) params.set("limit", String(limit));
  if ((messageID || "").trim()) params.set("message_id", messageID.trim());
  return (await readInbox(client, params, log, reader, signal)).messages;
}
async function readInbox(client, params, log, reader, signal) {
  const path = `/v1/messages/inbox?${params}`;
  const resp = await client.get(path, ...signal ? [signal] : []);
  let verificationErrors = 0;
  for (const msg of resp.messages) {
    try {
      msg.verification_error = false;
      const form = messageRowForm(msg);
      if (form === "refused" || form === "plaintext" && !displayMatchesSignedClaims(msg, reader)) {
        msg.projected_from_did = msg.from_did;
        msg.verification_status = "failed";
        continue;
      }
      hydrateAddressesFromSignedPayload(msg);
      msg.verification_status = await verifyInboxMessage(msg);
      if (isTrustedVerificationStatus(msg.verification_status) && signsAnotherSenderID(msg.signed_payload, msg.from_stable_id)) {
        msg.verification_status = "identity_mismatch";
      }
    } catch {
      msg.verification_status = "failed";
      msg.verification_error = true;
      verificationErrors++;
      log(`aweb: could not verify inbox message ${JSON.stringify(msg.message_id || "(missing id)")}; it remains unread`);
    }
  }
  if (verificationErrors > 0) {
    const noun = verificationErrors === 1 ? "message" : "messages";
    const verb = verificationErrors === 1 ? "it remains" : "they remain";
    log(`aweb: skipped verification for ${verificationErrors} inbox ${noun}; ${verb} unread`);
  }
  return resp;
}
function displayMatchesSignedClaims(msg, reader) {
  if (!msg.signed_payload) return true;
  return signedMailDisplayMatches(msg.signed_payload, {
    type: "mail",
    body: msg.body,
    subject: msg.subject,
    message_id: msg.message_id,
    conversation_id: msg.conversation_id,
    from_did: msg.from_did,
    to_did: msg.to_did
  }, reader);
}
function hydrateAddressesFromSignedPayload(msg) {
  msg.projected_from_did = msg.from_did;
  if (!msg.signed_payload) return;
  try {
    const payload = JSON.parse(msg.signed_payload);
    if (typeof payload.from_did === "string" && payload.from_did.trim()) {
      msg.from_did = payload.from_did;
    }
    if (typeof payload.from === "string" && payload.from.trim()) {
      msg.signed_from = payload.from;
    }
    if (typeof payload.to_did === "string" && payload.to_did.trim()) {
      msg.to_did = payload.to_did;
    }
    if (!msg.from_stable_id && typeof payload.from_stable_id === "string") {
      msg.from_stable_id = payload.from_stable_id;
    }
    if (!msg.to_stable_id && typeof payload.to_stable_id === "string") {
      msg.to_stable_id = payload.to_stable_id;
    }
    if (!msg.conversation_id && typeof payload.conversation_id === "string") {
      msg.conversation_id = payload.conversation_id;
    }
  } catch {
  }
}
async function ackMessage(client, messageId) {
  await client.post(`/v1/messages/${encodeURIComponent(messageId)}/ack`);
}
async function verifyInboxMessage(msg) {
  if (msg.signed_payload && msg.signature && msg.from_did) {
    const status2 = await verifySignedPayload(
      msg.signed_payload,
      msg.signature,
      msg.from_did,
      msg.signing_key_id || ""
    );
    if (status2 !== "verified") return status2;
    return signedPayloadConversationStatus(msg.signed_payload, msg.conversation_id);
  }
  const from = msg.from_address || msg.from_alias;
  const to = msg.to_address || msg.to_alias || "";
  const env = {
    from,
    from_did: msg.from_did || "",
    to,
    to_did: msg.to_did || "",
    type: "mail",
    subject: msg.subject,
    body: msg.body,
    timestamp: msg.created_at,
    from_stable_id: msg.from_stable_id,
    to_stable_id: msg.to_stable_id,
    message_id: msg.message_id,
    conversation_id: msg.conversation_id,
    signature: msg.signature,
    signing_key_id: msg.signing_key_id
  };
  const status = await verifyMessage(env);
  if (status === "failed" && msg.conversation_id) {
    const legacyStatus = await verifyMessage({ ...env, conversation_id: void 0 });
    return legacyStatus === "verified" ? "verified_legacy" : legacyStatus;
  }
  return status;
}

// packages/channel-core/src/api/chat.ts
async function fetchHistory(client, sessionId, unreadOnly = false, limit = 50, messageID, signal) {
  const params = new URLSearchParams();
  if (unreadOnly) params.set("unread_only", "true");
  if (limit > 0) params.set("limit", String(limit));
  if ((messageID || "").trim()) params.set("message_id", messageID.trim());
  const path = `/v1/chat/sessions/${encodeURIComponent(sessionId)}/messages?${params}`;
  const resp = await client.get(path, ...signal ? [signal] : []);
  for (const msg of resp.messages) {
    const rowConversation = msg.conversation_id;
    if (rowConversation && rowConversation !== sessionId) {
      msg.projected_from_did = msg.from_did;
      msg.verification_status = "failed";
      continue;
    }
    msg.conversation_id = sessionId;
    const form = messageRowForm(msg);
    if (form === "refused" || form === "plaintext" && !displayMatchesSignedClaims2(msg)) {
      msg.conversation_id = rowConversation;
      msg.projected_from_did = msg.from_did;
      msg.verification_status = "failed";
      continue;
    }
    hydrateAddressesFromSignedPayload2(msg);
    msg.verification_status = await verifyChatMessage(msg);
    if (isTrustedVerificationStatus(msg.verification_status) && signsAnotherSenderID(msg.signed_payload, msg.from_stable_id)) {
      msg.verification_status = "identity_mismatch";
    }
  }
  return resp.messages;
}
function displayMatchesSignedClaims2(msg) {
  if (!msg.signed_payload) return true;
  return signedDisplayMatches(msg.signed_payload, {
    type: "chat",
    body: msg.body,
    message_id: msg.message_id,
    conversation_id: msg.conversation_id,
    from_did: msg.from_did,
    to_did: msg.to_did
  });
}
function hydrateAddressesFromSignedPayload2(msg) {
  msg.projected_from_did = msg.from_did;
  if (!msg.signed_payload) return;
  try {
    const payload = JSON.parse(msg.signed_payload);
    if (typeof payload.from_did === "string" && payload.from_did.trim()) {
      msg.from_did = payload.from_did;
    }
    if (typeof payload.from === "string" && payload.from.trim()) {
      msg.signed_from = payload.from;
    }
    if (typeof payload.to_did === "string" && payload.to_did.trim()) {
      msg.to_did = payload.to_did;
    }
    if (!msg.from_stable_id && typeof payload.from_stable_id === "string") {
      msg.from_stable_id = payload.from_stable_id;
    }
    if (!msg.to_stable_id && typeof payload.to_stable_id === "string") {
      msg.to_stable_id = payload.to_stable_id;
    }
    if (!msg.conversation_id && typeof payload.conversation_id === "string") {
      msg.conversation_id = payload.conversation_id;
    }
  } catch {
  }
}
var CHAT_MARK_READ_BATCH_SIZE = 1e3;
var UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
function isOlderServerWatermarkAnswer(error) {
  if (!(error instanceof APIError) || error.statusCode !== 422) return false;
  let refusal2;
  try {
    refusal2 = JSON.parse(error.body);
  } catch {
    return false;
  }
  const detail = refusal2?.detail;
  if (!Array.isArray(detail)) return false;
  return detail.some((entry) => {
    const item = entry;
    return item?.type === "missing" && Array.isArray(item.loc) && item.loc.length === 2 && item.loc[0] === "body" && item.loc[1] === "up_to_message_id";
  });
}
function hasWellFormedMessageIDs(messageIds) {
  return messageIds.every((messageId) => UUID_PATTERN.test(messageId));
}
async function markRead(client, sessionId, messageIds) {
  if (messageIds.length === 0) {
    throw new Error("aweb: cannot mark chat read without presented message IDs");
  }
  const path = `/v1/chat/sessions/${encodeURIComponent(sessionId)}/read`;
  for (let start = 0; start < messageIds.length; start += CHAT_MARK_READ_BATCH_SIZE) {
    const chunk = messageIds.slice(start, start + CHAT_MARK_READ_BATCH_SIZE);
    try {
      try {
        await client.post(path, { message_ids: chunk });
      } catch (error) {
        if (!isOlderServerWatermarkAnswer(error) || !hasWellFormedMessageIDs(chunk)) throw error;
        try {
          await client.post(path, { up_to_message_id: chunk[chunk.length - 1] });
        } catch {
          throw error;
        }
      }
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      throw new Error(
        `aweb: marked ${start} of ${messageIds.length} presented chat messages; next mark-read chunk failed: ${detail}`,
        { cause: error }
      );
    }
  }
}
async function verifyChatMessage(msg) {
  if (msg.signed_payload && msg.signature && msg.from_did) {
    const status2 = await verifySignedPayload(
      msg.signed_payload,
      msg.signature,
      msg.from_did,
      msg.signing_key_id || ""
    );
    if (status2 !== "verified") return status2;
    return signedPayloadConversationStatus(msg.signed_payload, msg.conversation_id);
  }
  const from = msg.from_address || msg.from_agent;
  const env = {
    from,
    from_did: msg.from_did || "",
    to: msg.to_address || "",
    to_did: msg.to_did || "",
    type: "chat",
    subject: "",
    body: msg.body,
    timestamp: msg.timestamp,
    from_stable_id: msg.from_stable_id,
    to_stable_id: msg.to_stable_id,
    message_id: msg.message_id,
    conversation_id: msg.conversation_id,
    signature: msg.signature,
    signing_key_id: msg.signing_key_id
  };
  const status = await verifyMessage(env);
  if (status === "failed" && msg.conversation_id) {
    const legacyStatus = await verifyMessage({ ...env, conversation_id: void 0 });
    return legacyStatus === "verified" ? "verified_legacy" : legacyStatus;
  }
  return status;
}

// packages/channel-core/src/api/room.ts
var RoomPostRefusedError = class extends Error {
};
async function fetchRoomMessage(client, team, room, id) {
  const message = await client.get(`/v1/room/messages/${encodeURIComponent(id)}`);
  const status = await verifySignedPayload(message.signed_payload || "", message.signature || "", message.from_did || "", message.signing_key_id || "");
  if (status !== "verified") throw new RoomPostRefusedError("room post signature failed");
  const signed = JSON.parse(message.signed_payload);
  const displayed = {
    type: "chat",
    to: `team-room:${team}`,
    conversation_id: room,
    message_id: id,
    from_did: message.from_did,
    from: message.from_alias,
    subject: message.subject,
    body: message.body,
    timestamp: message.timestamp
  };
  if (message.team_id !== team || message.room_id !== room || message.conversation_id !== room || message.message_id !== id || signed.to_did || signed.to_stable_id || message.signing_key_id !== message.from_did || (signed.from_stable_id || "") !== (message.from_stable_id || "") || message.from_address && message.from_address !== signed.from || !signedClaimsEqual(message.signed_payload, displayed)) {
    throw new RoomPostRefusedError("room post signed bindings failed");
  }
  message.verification_status = status;
  message.projected_from_did = message.from_did;
  message.signed_from = signed.from;
  message.signed_from_team_id = team;
  return message;
}
async function ackRoomNotice(client, id) {
  await client.post(`/v1/room/notices/${encodeURIComponent(id)}/ack`, {});
}

// packages/channel-core/src/config.ts
import { lstatSync } from "node:fs";
import { readdir, readFile as readFile4 } from "node:fs/promises";
import { dirname as dirname2, isAbsolute, join, normalize, parse, relative, resolve, sep } from "node:path";

// packages/channel-core/node_modules/js-yaml/dist/js-yaml.mjs
function getDefaultExportFromCjs(x) {
  return x && x.__esModule && Object.prototype.hasOwnProperty.call(x, "default") ? x["default"] : x;
}
var jsYaml = {};
var loader = {};
var common = {};
var hasRequiredCommon;
function requireCommon() {
  if (hasRequiredCommon) return common;
  hasRequiredCommon = 1;
  function isNothing(subject) {
    return typeof subject === "undefined" || subject === null;
  }
  function isObject(subject) {
    return typeof subject === "object" && subject !== null;
  }
  function toArray(sequence) {
    if (Array.isArray(sequence)) return sequence;
    else if (isNothing(sequence)) return [];
    return [sequence];
  }
  function extend(target, source) {
    if (source) {
      const sourceKeys = Object.keys(source);
      for (let index = 0, length = sourceKeys.length; index < length; index += 1) {
        const key = sourceKeys[index];
        target[key] = source[key];
      }
    }
    return target;
  }
  function repeat(string, count) {
    let result = "";
    for (let cycle = 0; cycle < count; cycle += 1) {
      result += string;
    }
    return result;
  }
  function isNegativeZero(number) {
    return number === 0 && Number.NEGATIVE_INFINITY === 1 / number;
  }
  common.isNothing = isNothing;
  common.isObject = isObject;
  common.toArray = toArray;
  common.repeat = repeat;
  common.isNegativeZero = isNegativeZero;
  common.extend = extend;
  return common;
}
var exception;
var hasRequiredException;
function requireException() {
  if (hasRequiredException) return exception;
  hasRequiredException = 1;
  function formatError(exception2, compact) {
    let where = "";
    const message = exception2.reason || "(unknown reason)";
    if (!exception2.mark) return message;
    if (exception2.mark.name) {
      where += 'in "' + exception2.mark.name + '" ';
    }
    where += "(" + (exception2.mark.line + 1) + ":" + (exception2.mark.column + 1) + ")";
    if (!compact && exception2.mark.snippet) {
      where += "\n\n" + exception2.mark.snippet;
    }
    return message + " " + where;
  }
  function YAMLException2(reason, mark) {
    Error.call(this);
    this.name = "YAMLException";
    this.reason = reason;
    this.mark = mark;
    this.message = formatError(this, false);
    if (Error.captureStackTrace) {
      Error.captureStackTrace(this, this.constructor);
    } else {
      this.stack = new Error().stack || "";
    }
  }
  YAMLException2.prototype = Object.create(Error.prototype);
  YAMLException2.prototype.constructor = YAMLException2;
  YAMLException2.prototype.toString = function toString(compact) {
    return this.name + ": " + formatError(this, compact);
  };
  exception = YAMLException2;
  return exception;
}
var snippet;
var hasRequiredSnippet;
function requireSnippet() {
  if (hasRequiredSnippet) return snippet;
  hasRequiredSnippet = 1;
  const common2 = requireCommon();
  function getLine(buffer, lineStart, lineEnd, position, maxLineLength) {
    let head = "";
    let tail = "";
    const maxHalfLength = Math.floor(maxLineLength / 2) - 1;
    if (position - lineStart > maxHalfLength) {
      head = " ... ";
      lineStart = position - maxHalfLength + head.length;
    }
    if (lineEnd - position > maxHalfLength) {
      tail = " ...";
      lineEnd = position + maxHalfLength - tail.length;
    }
    return {
      str: head + buffer.slice(lineStart, lineEnd).replace(/\t/g, "\u2192") + tail,
      pos: position - lineStart + head.length
      // relative position
    };
  }
  function padStart(string, max) {
    return common2.repeat(" ", max - string.length) + string;
  }
  function makeSnippet(mark, options) {
    options = Object.create(options || null);
    if (!mark.buffer) return null;
    if (!options.maxLength) options.maxLength = 79;
    if (typeof options.indent !== "number") options.indent = 1;
    if (typeof options.linesBefore !== "number") options.linesBefore = 3;
    if (typeof options.linesAfter !== "number") options.linesAfter = 2;
    const re = /\r?\n|\r|\0/g;
    const lineStarts = [0];
    const lineEnds = [];
    let match;
    let foundLineNo = -1;
    while (match = re.exec(mark.buffer)) {
      lineEnds.push(match.index);
      lineStarts.push(match.index + match[0].length);
      if (mark.position <= match.index && foundLineNo < 0) {
        foundLineNo = lineStarts.length - 2;
      }
    }
    if (foundLineNo < 0) foundLineNo = lineStarts.length - 1;
    let result = "";
    const lineNoLength = Math.min(mark.line + options.linesAfter, lineEnds.length).toString().length;
    const maxLineLength = options.maxLength - (options.indent + lineNoLength + 3);
    for (let i = 1; i <= options.linesBefore; i++) {
      if (foundLineNo - i < 0) break;
      const line2 = getLine(
        mark.buffer,
        lineStarts[foundLineNo - i],
        lineEnds[foundLineNo - i],
        mark.position - (lineStarts[foundLineNo] - lineStarts[foundLineNo - i]),
        maxLineLength
      );
      result = common2.repeat(" ", options.indent) + padStart((mark.line - i + 1).toString(), lineNoLength) + " | " + line2.str + "\n" + result;
    }
    const line = getLine(mark.buffer, lineStarts[foundLineNo], lineEnds[foundLineNo], mark.position, maxLineLength);
    result += common2.repeat(" ", options.indent) + padStart((mark.line + 1).toString(), lineNoLength) + " | " + line.str + "\n";
    result += common2.repeat("-", options.indent + lineNoLength + 3 + line.pos) + "^\n";
    for (let i = 1; i <= options.linesAfter; i++) {
      if (foundLineNo + i >= lineEnds.length) break;
      const line2 = getLine(
        mark.buffer,
        lineStarts[foundLineNo + i],
        lineEnds[foundLineNo + i],
        mark.position - (lineStarts[foundLineNo] - lineStarts[foundLineNo + i]),
        maxLineLength
      );
      result += common2.repeat(" ", options.indent) + padStart((mark.line + i + 1).toString(), lineNoLength) + " | " + line2.str + "\n";
    }
    return result.replace(/\n$/, "");
  }
  snippet = makeSnippet;
  return snippet;
}
var type;
var hasRequiredType;
function requireType() {
  if (hasRequiredType) return type;
  hasRequiredType = 1;
  const YAMLException2 = requireException();
  const TYPE_CONSTRUCTOR_OPTIONS = [
    "kind",
    "multi",
    "resolve",
    "construct",
    "instanceOf",
    "predicate",
    "represent",
    "representName",
    "defaultStyle",
    "styleAliases"
  ];
  const YAML_NODE_KINDS = [
    "scalar",
    "sequence",
    "mapping"
  ];
  function compileStyleAliases(map2) {
    const result = {};
    if (map2 !== null) {
      Object.keys(map2).forEach(function(style) {
        map2[style].forEach(function(alias) {
          result[String(alias)] = style;
        });
      });
    }
    return result;
  }
  function Type2(tag, options) {
    options = options || {};
    Object.keys(options).forEach(function(name) {
      if (TYPE_CONSTRUCTOR_OPTIONS.indexOf(name) === -1) {
        throw new YAMLException2('Unknown option "' + name + '" is met in definition of "' + tag + '" YAML type.');
      }
    });
    this.options = options;
    this.tag = tag;
    this.kind = options["kind"] || null;
    this.resolve = options["resolve"] || function() {
      return true;
    };
    this.construct = options["construct"] || function(data) {
      return data;
    };
    this.instanceOf = options["instanceOf"] || null;
    this.predicate = options["predicate"] || null;
    this.represent = options["represent"] || null;
    this.representName = options["representName"] || null;
    this.defaultStyle = options["defaultStyle"] || null;
    this.multi = options["multi"] || false;
    this.styleAliases = compileStyleAliases(options["styleAliases"] || null);
    if (YAML_NODE_KINDS.indexOf(this.kind) === -1) {
      throw new YAMLException2('Unknown kind "' + this.kind + '" is specified for "' + tag + '" YAML type.');
    }
  }
  type = Type2;
  return type;
}
var schema;
var hasRequiredSchema;
function requireSchema() {
  if (hasRequiredSchema) return schema;
  hasRequiredSchema = 1;
  const YAMLException2 = requireException();
  const Type2 = requireType();
  function compileList(schema2, name) {
    const result = [];
    schema2[name].forEach(function(currentType) {
      let newIndex = result.length;
      result.forEach(function(previousType, previousIndex) {
        if (previousType.tag === currentType.tag && previousType.kind === currentType.kind && previousType.multi === currentType.multi) {
          newIndex = previousIndex;
        }
      });
      result[newIndex] = currentType;
    });
    return result;
  }
  function compileMap() {
    const result = {
      scalar: {},
      sequence: {},
      mapping: {},
      fallback: {},
      multi: {
        scalar: [],
        sequence: [],
        mapping: [],
        fallback: []
      }
    };
    function collectType(type2) {
      if (type2.multi) {
        result.multi[type2.kind].push(type2);
        result.multi["fallback"].push(type2);
      } else {
        result[type2.kind][type2.tag] = result["fallback"][type2.tag] = type2;
      }
    }
    for (let index = 0, length = arguments.length; index < length; index += 1) {
      arguments[index].forEach(collectType);
    }
    return result;
  }
  function Schema2(definition) {
    return this.extend(definition);
  }
  Schema2.prototype.extend = function extend(definition) {
    let implicit = [];
    let explicit = [];
    if (definition instanceof Type2) {
      explicit.push(definition);
    } else if (Array.isArray(definition)) {
      explicit = explicit.concat(definition);
    } else if (definition && (Array.isArray(definition.implicit) || Array.isArray(definition.explicit))) {
      if (definition.implicit) implicit = implicit.concat(definition.implicit);
      if (definition.explicit) explicit = explicit.concat(definition.explicit);
    } else {
      throw new YAMLException2("Schema.extend argument should be a Type, [ Type ], or a schema definition ({ implicit: [...], explicit: [...] })");
    }
    implicit.forEach(function(type2) {
      if (!(type2 instanceof Type2)) {
        throw new YAMLException2("Specified list of YAML types (or a single Type object) contains a non-Type object.");
      }
      if (type2.loadKind && type2.loadKind !== "scalar") {
        throw new YAMLException2("There is a non-scalar type in the implicit list of a schema. Implicit resolving of such types is not supported.");
      }
      if (type2.multi) {
        throw new YAMLException2("There is a multi type in the implicit list of a schema. Multi tags can only be listed as explicit.");
      }
    });
    explicit.forEach(function(type2) {
      if (!(type2 instanceof Type2)) {
        throw new YAMLException2("Specified list of YAML types (or a single Type object) contains a non-Type object.");
      }
    });
    const result = Object.create(Schema2.prototype);
    result.implicit = (this.implicit || []).concat(implicit);
    result.explicit = (this.explicit || []).concat(explicit);
    result.compiledImplicit = compileList(result, "implicit");
    result.compiledExplicit = compileList(result, "explicit");
    result.compiledTypeMap = compileMap(result.compiledImplicit, result.compiledExplicit);
    return result;
  };
  schema = Schema2;
  return schema;
}
var str;
var hasRequiredStr;
function requireStr() {
  if (hasRequiredStr) return str;
  hasRequiredStr = 1;
  const Type2 = requireType();
  str = new Type2("tag:yaml.org,2002:str", {
    kind: "scalar",
    construct: function(data) {
      return data !== null ? data : "";
    }
  });
  return str;
}
var seq;
var hasRequiredSeq;
function requireSeq() {
  if (hasRequiredSeq) return seq;
  hasRequiredSeq = 1;
  const Type2 = requireType();
  seq = new Type2("tag:yaml.org,2002:seq", {
    kind: "sequence",
    construct: function(data) {
      return data !== null ? data : [];
    }
  });
  return seq;
}
var map;
var hasRequiredMap;
function requireMap() {
  if (hasRequiredMap) return map;
  hasRequiredMap = 1;
  const Type2 = requireType();
  map = new Type2("tag:yaml.org,2002:map", {
    kind: "mapping",
    construct: function(data) {
      return data !== null ? data : {};
    }
  });
  return map;
}
var failsafe;
var hasRequiredFailsafe;
function requireFailsafe() {
  if (hasRequiredFailsafe) return failsafe;
  hasRequiredFailsafe = 1;
  const Schema2 = requireSchema();
  failsafe = new Schema2({
    explicit: [
      requireStr(),
      requireSeq(),
      requireMap()
    ]
  });
  return failsafe;
}
var _null;
var hasRequired_null;
function require_null() {
  if (hasRequired_null) return _null;
  hasRequired_null = 1;
  const Type2 = requireType();
  function resolveYamlNull(data) {
    if (data === null) return true;
    const max = data.length;
    return max === 1 && data === "~" || max === 4 && (data === "null" || data === "Null" || data === "NULL");
  }
  function constructYamlNull() {
    return null;
  }
  function isNull(object2) {
    return object2 === null;
  }
  _null = new Type2("tag:yaml.org,2002:null", {
    kind: "scalar",
    resolve: resolveYamlNull,
    construct: constructYamlNull,
    predicate: isNull,
    represent: {
      canonical: function() {
        return "~";
      },
      lowercase: function() {
        return "null";
      },
      uppercase: function() {
        return "NULL";
      },
      camelcase: function() {
        return "Null";
      },
      empty: function() {
        return "";
      }
    },
    defaultStyle: "lowercase"
  });
  return _null;
}
var bool;
var hasRequiredBool;
function requireBool() {
  if (hasRequiredBool) return bool;
  hasRequiredBool = 1;
  const Type2 = requireType();
  function resolveYamlBoolean(data) {
    if (data === null) return false;
    const max = data.length;
    return max === 4 && (data === "true" || data === "True" || data === "TRUE") || max === 5 && (data === "false" || data === "False" || data === "FALSE");
  }
  function constructYamlBoolean(data) {
    return data === "true" || data === "True" || data === "TRUE";
  }
  function isBoolean(object2) {
    return Object.prototype.toString.call(object2) === "[object Boolean]";
  }
  bool = new Type2("tag:yaml.org,2002:bool", {
    kind: "scalar",
    resolve: resolveYamlBoolean,
    construct: constructYamlBoolean,
    predicate: isBoolean,
    represent: {
      lowercase: function(object2) {
        return object2 ? "true" : "false";
      },
      uppercase: function(object2) {
        return object2 ? "TRUE" : "FALSE";
      },
      camelcase: function(object2) {
        return object2 ? "True" : "False";
      }
    },
    defaultStyle: "lowercase"
  });
  return bool;
}
var int;
var hasRequiredInt;
function requireInt() {
  if (hasRequiredInt) return int;
  hasRequiredInt = 1;
  const common2 = requireCommon();
  const Type2 = requireType();
  function isHexCode(c) {
    return c >= 48 && c <= 57 || c >= 65 && c <= 70 || c >= 97 && c <= 102;
  }
  function isOctCode(c) {
    return c >= 48 && c <= 55;
  }
  function isDecCode(c) {
    return c >= 48 && c <= 57;
  }
  function resolveYamlInteger(data) {
    if (data === null) return false;
    const max = data.length;
    let index = 0;
    let hasDigits = false;
    if (!max) return false;
    let ch = data[index];
    if (ch === "-" || ch === "+") {
      ch = data[++index];
    }
    if (ch === "0") {
      if (index + 1 === max) return true;
      ch = data[++index];
      if (ch === "b") {
        index++;
        for (; index < max; index++) {
          ch = data[index];
          if (ch !== "0" && ch !== "1") return false;
          hasDigits = true;
        }
        return hasDigits && isFinite(parseYamlInteger(data));
      }
      if (ch === "x") {
        index++;
        for (; index < max; index++) {
          if (!isHexCode(data.charCodeAt(index))) return false;
          hasDigits = true;
        }
        return hasDigits && isFinite(parseYamlInteger(data));
      }
      if (ch === "o") {
        index++;
        for (; index < max; index++) {
          if (!isOctCode(data.charCodeAt(index))) return false;
          hasDigits = true;
        }
        return hasDigits && isFinite(parseYamlInteger(data));
      }
    }
    for (; index < max; index++) {
      if (!isDecCode(data.charCodeAt(index))) {
        return false;
      }
      hasDigits = true;
    }
    if (!hasDigits) return false;
    return isFinite(parseYamlInteger(data));
  }
  function parseYamlInteger(data) {
    let value = data;
    let sign2 = 1;
    let ch = value[0];
    if (ch === "-" || ch === "+") {
      if (ch === "-") sign2 = -1;
      value = value.slice(1);
      ch = value[0];
    }
    if (value === "0") return 0;
    if (ch === "0") {
      if (value[1] === "b") return sign2 * parseInt(value.slice(2), 2);
      if (value[1] === "x") return sign2 * parseInt(value.slice(2), 16);
      if (value[1] === "o") return sign2 * parseInt(value.slice(2), 8);
    }
    return sign2 * parseInt(value, 10);
  }
  function constructYamlInteger(data) {
    return parseYamlInteger(data);
  }
  function isInteger(object2) {
    return Object.prototype.toString.call(object2) === "[object Number]" && (object2 % 1 === 0 && !common2.isNegativeZero(object2));
  }
  int = new Type2("tag:yaml.org,2002:int", {
    kind: "scalar",
    resolve: resolveYamlInteger,
    construct: constructYamlInteger,
    predicate: isInteger,
    represent: {
      binary: function(obj) {
        return obj >= 0 ? "0b" + obj.toString(2) : "-0b" + obj.toString(2).slice(1);
      },
      octal: function(obj) {
        return obj >= 0 ? "0o" + obj.toString(8) : "-0o" + obj.toString(8).slice(1);
      },
      decimal: function(obj) {
        return obj.toString(10);
      },
      hexadecimal: function(obj) {
        return obj >= 0 ? "0x" + obj.toString(16).toUpperCase() : "-0x" + obj.toString(16).toUpperCase().slice(1);
      }
    },
    defaultStyle: "decimal",
    styleAliases: {
      binary: [2, "bin"],
      octal: [8, "oct"],
      decimal: [10, "dec"],
      hexadecimal: [16, "hex"]
    }
  });
  return int;
}
var float;
var hasRequiredFloat;
function requireFloat() {
  if (hasRequiredFloat) return float;
  hasRequiredFloat = 1;
  const common2 = requireCommon();
  const Type2 = requireType();
  const YAML_FLOAT_PATTERN = new RegExp(
    // 2.5e4, 2.5 and integers
    "^(?:[-+]?(?:[0-9]+)(?:\\.[0-9]*)?(?:[eE][-+]?[0-9]+)?|\\.[0-9]+(?:[eE][-+]?[0-9]+)?|[-+]?\\.(?:inf|Inf|INF)|\\.(?:nan|NaN|NAN))$"
  );
  const YAML_FLOAT_SPECIAL_PATTERN = new RegExp(
    "^(?:[-+]?\\.(?:inf|Inf|INF)|\\.(?:nan|NaN|NAN))$"
  );
  function resolveYamlFloat(data) {
    if (data === null) return false;
    if (!YAML_FLOAT_PATTERN.test(data)) {
      return false;
    }
    if (isFinite(parseFloat(data, 10))) {
      return true;
    }
    return YAML_FLOAT_SPECIAL_PATTERN.test(data);
  }
  function constructYamlFloat(data) {
    let value = data.toLowerCase();
    const sign2 = value[0] === "-" ? -1 : 1;
    if ("+-".indexOf(value[0]) >= 0) {
      value = value.slice(1);
    }
    if (value === ".inf") {
      return sign2 === 1 ? Number.POSITIVE_INFINITY : Number.NEGATIVE_INFINITY;
    } else if (value === ".nan") {
      return NaN;
    }
    return sign2 * parseFloat(value, 10);
  }
  const SCIENTIFIC_WITHOUT_DOT = /^[-+]?[0-9]+e/;
  function representYamlFloat(object2, style) {
    if (isNaN(object2)) {
      switch (style) {
        case "lowercase":
          return ".nan";
        case "uppercase":
          return ".NAN";
        case "camelcase":
          return ".NaN";
      }
    } else if (Number.POSITIVE_INFINITY === object2) {
      switch (style) {
        case "lowercase":
          return ".inf";
        case "uppercase":
          return ".INF";
        case "camelcase":
          return ".Inf";
      }
    } else if (Number.NEGATIVE_INFINITY === object2) {
      switch (style) {
        case "lowercase":
          return "-.inf";
        case "uppercase":
          return "-.INF";
        case "camelcase":
          return "-.Inf";
      }
    } else if (common2.isNegativeZero(object2)) {
      return "-0.0";
    }
    const res = object2.toString(10);
    return SCIENTIFIC_WITHOUT_DOT.test(res) ? res.replace("e", ".e") : res;
  }
  function isFloat(object2) {
    return Object.prototype.toString.call(object2) === "[object Number]" && (object2 % 1 !== 0 || common2.isNegativeZero(object2));
  }
  float = new Type2("tag:yaml.org,2002:float", {
    kind: "scalar",
    resolve: resolveYamlFloat,
    construct: constructYamlFloat,
    predicate: isFloat,
    represent: representYamlFloat,
    defaultStyle: "lowercase"
  });
  return float;
}
var json;
var hasRequiredJson;
function requireJson() {
  if (hasRequiredJson) return json;
  hasRequiredJson = 1;
  json = requireFailsafe().extend({
    implicit: [
      require_null(),
      requireBool(),
      requireInt(),
      requireFloat()
    ]
  });
  return json;
}
var core;
var hasRequiredCore;
function requireCore() {
  if (hasRequiredCore) return core;
  hasRequiredCore = 1;
  core = requireJson();
  return core;
}
var timestamp;
var hasRequiredTimestamp;
function requireTimestamp() {
  if (hasRequiredTimestamp) return timestamp;
  hasRequiredTimestamp = 1;
  const Type2 = requireType();
  const YAML_DATE_REGEXP = new RegExp(
    "^([0-9][0-9][0-9][0-9])-([0-9][0-9])-([0-9][0-9])$"
  );
  const YAML_TIMESTAMP_REGEXP = new RegExp(
    "^([0-9][0-9][0-9][0-9])-([0-9][0-9]?)-([0-9][0-9]?)(?:[Tt]|[ \\t]+)([0-9][0-9]?):([0-9][0-9]):([0-9][0-9])(?:\\.([0-9]*))?(?:[ \\t]*(Z|([-+])([0-9][0-9]?)(?::([0-9][0-9]))?))?$"
  );
  function resolveYamlTimestamp(data) {
    if (data === null) return false;
    if (YAML_DATE_REGEXP.exec(data) !== null) return true;
    if (YAML_TIMESTAMP_REGEXP.exec(data) !== null) return true;
    return false;
  }
  function constructYamlTimestamp(data) {
    let fraction = 0;
    let delta = null;
    let match = YAML_DATE_REGEXP.exec(data);
    if (match === null) match = YAML_TIMESTAMP_REGEXP.exec(data);
    if (match === null) throw new Error("Date resolve error");
    const year = +match[1];
    const month = +match[2] - 1;
    const day = +match[3];
    if (!match[4]) {
      return new Date(Date.UTC(year, month, day));
    }
    const hour = +match[4];
    const minute = +match[5];
    const second = +match[6];
    if (match[7]) {
      fraction = match[7].slice(0, 3);
      while (fraction.length < 3) {
        fraction += "0";
      }
      fraction = +fraction;
    }
    if (match[9]) {
      const tzHour = +match[10];
      const tzMinute = +(match[11] || 0);
      delta = (tzHour * 60 + tzMinute) * 6e4;
      if (match[9] === "-") delta = -delta;
    }
    const date = new Date(Date.UTC(year, month, day, hour, minute, second, fraction));
    if (delta) date.setTime(date.getTime() - delta);
    return date;
  }
  function representYamlTimestamp(object2) {
    return object2.toISOString();
  }
  timestamp = new Type2("tag:yaml.org,2002:timestamp", {
    kind: "scalar",
    resolve: resolveYamlTimestamp,
    construct: constructYamlTimestamp,
    instanceOf: Date,
    represent: representYamlTimestamp
  });
  return timestamp;
}
var merge;
var hasRequiredMerge;
function requireMerge() {
  if (hasRequiredMerge) return merge;
  hasRequiredMerge = 1;
  const Type2 = requireType();
  function resolveYamlMerge(data) {
    return data === "<<" || data === null;
  }
  merge = new Type2("tag:yaml.org,2002:merge", {
    kind: "scalar",
    resolve: resolveYamlMerge
  });
  return merge;
}
var binary;
var hasRequiredBinary;
function requireBinary() {
  if (hasRequiredBinary) return binary;
  hasRequiredBinary = 1;
  const Type2 = requireType();
  const BASE64_MAP = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=\n\r";
  function resolveYamlBinary(data) {
    if (data === null) return false;
    let bitlen = 0;
    const max = data.length;
    const map2 = BASE64_MAP;
    for (let idx = 0; idx < max; idx++) {
      const code = map2.indexOf(data.charAt(idx));
      if (code > 64) continue;
      if (code < 0) return false;
      bitlen += 6;
    }
    return bitlen % 8 === 0;
  }
  function constructYamlBinary(data) {
    const input = data.replace(/[\r\n=]/g, "");
    const max = input.length;
    const map2 = BASE64_MAP;
    let bits = 0;
    const result = [];
    for (let idx = 0; idx < max; idx++) {
      if (idx % 4 === 0 && idx) {
        result.push(bits >> 16 & 255);
        result.push(bits >> 8 & 255);
        result.push(bits & 255);
      }
      bits = bits << 6 | map2.indexOf(input.charAt(idx));
    }
    const tailbits = max % 4 * 6;
    if (tailbits === 0) {
      result.push(bits >> 16 & 255);
      result.push(bits >> 8 & 255);
      result.push(bits & 255);
    } else if (tailbits === 18) {
      result.push(bits >> 10 & 255);
      result.push(bits >> 2 & 255);
    } else if (tailbits === 12) {
      result.push(bits >> 4 & 255);
    }
    return new Uint8Array(result);
  }
  function representYamlBinary(object2) {
    let result = "";
    let bits = 0;
    const max = object2.length;
    const map2 = BASE64_MAP;
    for (let idx = 0; idx < max; idx++) {
      if (idx % 3 === 0 && idx) {
        result += map2[bits >> 18 & 63];
        result += map2[bits >> 12 & 63];
        result += map2[bits >> 6 & 63];
        result += map2[bits & 63];
      }
      bits = (bits << 8) + object2[idx];
    }
    const tail = max % 3;
    if (tail === 0) {
      result += map2[bits >> 18 & 63];
      result += map2[bits >> 12 & 63];
      result += map2[bits >> 6 & 63];
      result += map2[bits & 63];
    } else if (tail === 2) {
      result += map2[bits >> 10 & 63];
      result += map2[bits >> 4 & 63];
      result += map2[bits << 2 & 63];
      result += map2[64];
    } else if (tail === 1) {
      result += map2[bits >> 2 & 63];
      result += map2[bits << 4 & 63];
      result += map2[64];
      result += map2[64];
    }
    return result;
  }
  function isBinary(obj) {
    return Object.prototype.toString.call(obj) === "[object Uint8Array]";
  }
  binary = new Type2("tag:yaml.org,2002:binary", {
    kind: "scalar",
    resolve: resolveYamlBinary,
    construct: constructYamlBinary,
    predicate: isBinary,
    represent: representYamlBinary
  });
  return binary;
}
var omap;
var hasRequiredOmap;
function requireOmap() {
  if (hasRequiredOmap) return omap;
  hasRequiredOmap = 1;
  const Type2 = requireType();
  const _hasOwnProperty = Object.prototype.hasOwnProperty;
  const _toString = Object.prototype.toString;
  function resolveYamlOmap(data) {
    if (data === null) return true;
    const objectKeys = {};
    const object2 = data;
    for (let index = 0, length = object2.length; index < length; index += 1) {
      const pair = object2[index];
      let pairHasKey = false;
      if (_toString.call(pair) !== "[object Object]") return false;
      let pairKey;
      for (pairKey in pair) {
        if (_hasOwnProperty.call(pair, pairKey)) {
          if (!pairHasKey) pairHasKey = true;
          else return false;
        }
      }
      if (!pairHasKey) return false;
      if (_hasOwnProperty.call(objectKeys, pairKey)) return false;
      Object.defineProperty(objectKeys, pairKey, { value: true });
    }
    return true;
  }
  function constructYamlOmap(data) {
    return data !== null ? data : [];
  }
  omap = new Type2("tag:yaml.org,2002:omap", {
    kind: "sequence",
    resolve: resolveYamlOmap,
    construct: constructYamlOmap
  });
  return omap;
}
var pairs;
var hasRequiredPairs;
function requirePairs() {
  if (hasRequiredPairs) return pairs;
  hasRequiredPairs = 1;
  const Type2 = requireType();
  const _toString = Object.prototype.toString;
  function resolveYamlPairs(data) {
    if (data === null) return true;
    const object2 = data;
    const result = new Array(object2.length);
    for (let index = 0, length = object2.length; index < length; index += 1) {
      const pair = object2[index];
      if (_toString.call(pair) !== "[object Object]") return false;
      const keys = Object.keys(pair);
      if (keys.length !== 1) return false;
      result[index] = [keys[0], pair[keys[0]]];
    }
    return true;
  }
  function constructYamlPairs(data) {
    if (data === null) return [];
    const object2 = data;
    const result = new Array(object2.length);
    for (let index = 0, length = object2.length; index < length; index += 1) {
      const pair = object2[index];
      const keys = Object.keys(pair);
      result[index] = [keys[0], pair[keys[0]]];
    }
    return result;
  }
  pairs = new Type2("tag:yaml.org,2002:pairs", {
    kind: "sequence",
    resolve: resolveYamlPairs,
    construct: constructYamlPairs
  });
  return pairs;
}
var set;
var hasRequiredSet;
function requireSet() {
  if (hasRequiredSet) return set;
  hasRequiredSet = 1;
  const Type2 = requireType();
  const _hasOwnProperty = Object.prototype.hasOwnProperty;
  function resolveYamlSet(data) {
    if (data === null) return true;
    const object2 = data;
    for (const key in object2) {
      if (_hasOwnProperty.call(object2, key)) {
        if (object2[key] !== null) return false;
      }
    }
    return true;
  }
  function constructYamlSet(data) {
    return data !== null ? data : {};
  }
  set = new Type2("tag:yaml.org,2002:set", {
    kind: "mapping",
    resolve: resolveYamlSet,
    construct: constructYamlSet
  });
  return set;
}
var _default;
var hasRequired_default;
function require_default() {
  if (hasRequired_default) return _default;
  hasRequired_default = 1;
  _default = requireCore().extend({
    implicit: [
      requireTimestamp(),
      requireMerge()
    ],
    explicit: [
      requireBinary(),
      requireOmap(),
      requirePairs(),
      requireSet()
    ]
  });
  return _default;
}
var hasRequiredLoader;
function requireLoader() {
  if (hasRequiredLoader) return loader;
  hasRequiredLoader = 1;
  const common2 = requireCommon();
  const YAMLException2 = requireException();
  const makeSnippet = requireSnippet();
  const DEFAULT_SCHEMA2 = require_default();
  const _hasOwnProperty = Object.prototype.hasOwnProperty;
  const CONTEXT_FLOW_IN = 1;
  const CONTEXT_FLOW_OUT = 2;
  const CONTEXT_BLOCK_IN = 3;
  const CONTEXT_BLOCK_OUT = 4;
  const CHOMPING_CLIP = 1;
  const CHOMPING_STRIP = 2;
  const CHOMPING_KEEP = 3;
  const PATTERN_NON_PRINTABLE = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x84\x86-\x9F\uFFFE\uFFFF]|[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?:[^\uD800-\uDBFF]|^)[\uDC00-\uDFFF]/;
  const PATTERN_NON_ASCII_LINE_BREAKS = /[\x85\u2028\u2029]/;
  const PATTERN_FLOW_INDICATORS = /[,\[\]{}]/;
  const PATTERN_TAG_HANDLE = /^(?:!|!!|![0-9A-Za-z-]+!)$/;
  const PATTERN_TAG_URI = /^(?:!|[^,\[\]{}])(?:%[0-9a-f]{2}|[0-9a-z\-#;/?:@&=+$,_.!~*'()\[\]])*$/i;
  function _class(obj) {
    return Object.prototype.toString.call(obj);
  }
  function isEol(c) {
    return c === 10 || c === 13;
  }
  function isWhiteSpace(c) {
    return c === 9 || c === 32;
  }
  function isWsOrEol(c) {
    return c === 9 || c === 32 || c === 10 || c === 13;
  }
  function isFlowIndicator(c) {
    return c === 44 || c === 91 || c === 93 || c === 123 || c === 125;
  }
  function fromHexCode(c) {
    if (c >= 48 && c <= 57) {
      return c - 48;
    }
    const lc = c | 32;
    if (lc >= 97 && lc <= 102) {
      return lc - 97 + 10;
    }
    return -1;
  }
  function escapedHexLen(c) {
    if (c === 120) {
      return 2;
    }
    if (c === 117) {
      return 4;
    }
    if (c === 85) {
      return 8;
    }
    return 0;
  }
  function fromDecimalCode(c) {
    if (c >= 48 && c <= 57) {
      return c - 48;
    }
    return -1;
  }
  function simpleEscapeSequence(c) {
    switch (c) {
      case 48:
        return "\0";
      case 97:
        return "\x07";
      case 98:
        return "\b";
      case 116:
        return "	";
      case 9:
        return "	";
      case 110:
        return "\n";
      case 118:
        return "\v";
      case 102:
        return "\f";
      case 114:
        return "\r";
      case 101:
        return "\x1B";
      case 32:
        return " ";
      case 34:
        return '"';
      case 47:
        return "/";
      case 92:
        return "\\";
      case 78:
        return "\x85";
      case 95:
        return "\xA0";
      case 76:
        return "\u2028";
      case 80:
        return "\u2029";
      default:
        return "";
    }
  }
  function charFromCodepoint(c) {
    if (c <= 65535) {
      return String.fromCharCode(c);
    }
    return String.fromCharCode(
      (c - 65536 >> 10) + 55296,
      (c - 65536 & 1023) + 56320
    );
  }
  function setProperty(object2, key, value) {
    if (key === "__proto__") {
      Object.defineProperty(object2, key, {
        configurable: true,
        enumerable: true,
        writable: true,
        value
      });
    } else {
      object2[key] = value;
    }
  }
  const simpleEscapeCheck = new Array(256);
  const simpleEscapeMap = new Array(256);
  for (let i = 0; i < 256; i++) {
    simpleEscapeCheck[i] = simpleEscapeSequence(i) ? 1 : 0;
    simpleEscapeMap[i] = simpleEscapeSequence(i);
  }
  function State(input, options) {
    this.input = input;
    this.filename = options["filename"] || null;
    this.schema = options["schema"] || DEFAULT_SCHEMA2;
    this.onWarning = options["onWarning"] || null;
    this.legacy = options["legacy"] || false;
    this.json = options["json"] || false;
    this.listener = options["listener"] || null;
    this.maxDepth = typeof options["maxDepth"] === "number" ? options["maxDepth"] : 100;
    this.maxTotalMergeKeys = typeof options["maxTotalMergeKeys"] === "number" ? options["maxTotalMergeKeys"] : 1e4;
    this.implicitTypes = this.schema.compiledImplicit;
    this.typeMap = this.schema.compiledTypeMap;
    this.length = input.length;
    this.position = 0;
    this.line = 0;
    this.lineStart = 0;
    this.lineIndent = 0;
    this.depth = 0;
    this.totalMergeKeys = 0;
    this.firstTabInLine = -1;
    this.documents = [];
    this.anchorMapTransactions = [];
  }
  function generateError(state, message) {
    const mark = {
      name: state.filename,
      buffer: state.input.slice(0, -1),
      // omit trailing \0
      position: state.position,
      line: state.line,
      column: state.position - state.lineStart
    };
    mark.snippet = makeSnippet(mark);
    return new YAMLException2(message, mark);
  }
  function throwError(state, message) {
    throw generateError(state, message);
  }
  function throwWarning(state, message) {
    if (state.onWarning) {
      state.onWarning.call(null, generateError(state, message));
    }
  }
  function storeAnchor(state, name, value) {
    const transactions = state.anchorMapTransactions;
    if (transactions.length !== 0) {
      const transaction = transactions[transactions.length - 1];
      if (!_hasOwnProperty.call(transaction, name)) {
        transaction[name] = {
          existed: _hasOwnProperty.call(state.anchorMap, name),
          value: state.anchorMap[name]
        };
      }
    }
    state.anchorMap[name] = value;
  }
  function beginAnchorTransaction(state) {
    state.anchorMapTransactions.push(/* @__PURE__ */ Object.create(null));
  }
  function commitAnchorTransaction(state) {
    const transaction = state.anchorMapTransactions.pop();
    const transactions = state.anchorMapTransactions;
    if (transactions.length === 0) return;
    const parent = transactions[transactions.length - 1];
    const names = Object.keys(transaction);
    for (let index = 0, length = names.length; index < length; index += 1) {
      const name = names[index];
      if (!_hasOwnProperty.call(parent, name)) {
        parent[name] = transaction[name];
      }
    }
  }
  function rollbackAnchorTransaction(state) {
    const transaction = state.anchorMapTransactions.pop();
    const names = Object.keys(transaction);
    for (let index = names.length - 1; index >= 0; index -= 1) {
      const entry = transaction[names[index]];
      if (entry.existed) {
        state.anchorMap[names[index]] = entry.value;
      } else {
        delete state.anchorMap[names[index]];
      }
    }
  }
  function snapshotState(state) {
    return {
      position: state.position,
      line: state.line,
      lineStart: state.lineStart,
      lineIndent: state.lineIndent,
      firstTabInLine: state.firstTabInLine,
      tag: state.tag,
      anchor: state.anchor,
      kind: state.kind,
      result: state.result
    };
  }
  function restoreState(state, snapshot) {
    state.position = snapshot.position;
    state.line = snapshot.line;
    state.lineStart = snapshot.lineStart;
    state.lineIndent = snapshot.lineIndent;
    state.firstTabInLine = snapshot.firstTabInLine;
    state.tag = snapshot.tag;
    state.anchor = snapshot.anchor;
    state.kind = snapshot.kind;
    state.result = snapshot.result;
  }
  const directiveHandlers = {
    YAML: function handleYamlDirective(state, name, args) {
      if (state.version !== null) {
        throwError(state, "duplication of %YAML directive");
      }
      if (args.length !== 1) {
        throwError(state, "YAML directive accepts exactly one argument");
      }
      const match = /^([0-9]+)\.([0-9]+)$/.exec(args[0]);
      if (match === null) {
        throwError(state, "ill-formed argument of the YAML directive");
      }
      const major = parseInt(match[1], 10);
      const minor = parseInt(match[2], 10);
      if (major !== 1) {
        throwError(state, "unacceptable YAML version of the document");
      }
      state.version = args[0];
      state.checkLineBreaks = minor < 2;
      if (minor !== 1 && minor !== 2) {
        throwWarning(state, "unsupported YAML version of the document");
      }
    },
    TAG: function handleTagDirective(state, name, args) {
      let prefix;
      if (args.length !== 2) {
        throwError(state, "TAG directive accepts exactly two arguments");
      }
      const handle = args[0];
      prefix = args[1];
      if (!PATTERN_TAG_HANDLE.test(handle)) {
        throwError(state, "ill-formed tag handle (first argument) of the TAG directive");
      }
      if (_hasOwnProperty.call(state.tagMap, handle)) {
        throwError(state, 'there is a previously declared suffix for "' + handle + '" tag handle');
      }
      if (!PATTERN_TAG_URI.test(prefix)) {
        throwError(state, "ill-formed tag prefix (second argument) of the TAG directive");
      }
      try {
        prefix = decodeURIComponent(prefix);
      } catch (err2) {
        throwError(state, "tag prefix is malformed: " + prefix);
      }
      state.tagMap[handle] = prefix;
    }
  };
  function captureSegment(state, start, end2, checkJson) {
    if (start < end2) {
      const _result = state.input.slice(start, end2);
      if (checkJson) {
        for (let _position = 0, _length = _result.length; _position < _length; _position += 1) {
          const _character = _result.charCodeAt(_position);
          if (!(_character === 9 || _character >= 32 && _character <= 1114111)) {
            throwError(state, "expected valid JSON character");
          }
        }
      } else if (PATTERN_NON_PRINTABLE.test(_result)) {
        throwError(state, "the stream contains non-printable characters");
      }
      state.result += _result;
    }
  }
  function chargeMergeWork(state) {
    state.totalMergeKeys++;
    if (state.maxTotalMergeKeys !== -1 && state.totalMergeKeys > state.maxTotalMergeKeys) {
      throwError(state, "merge keys exceeded maxTotalMergeKeys (" + state.maxTotalMergeKeys + ")");
    }
  }
  function mergeMappings(state, destination, source, overridableKeys) {
    if (!common2.isObject(source)) {
      throwError(state, "cannot merge mappings; the provided source object is unacceptable");
    }
    chargeMergeWork(state);
    const sourceKeys = Object.keys(source);
    for (let index = 0, quantity = sourceKeys.length; index < quantity; index += 1) {
      const key = sourceKeys[index];
      chargeMergeWork(state);
      if (!_hasOwnProperty.call(destination, key)) {
        setProperty(destination, key, source[key]);
        overridableKeys[key] = true;
      }
    }
  }
  function storeMappingPair(state, _result, overridableKeys, keyTag, keyNode, valueNode, startLine, startLineStart, startPos) {
    if (Array.isArray(keyNode)) {
      keyNode = Array.prototype.slice.call(keyNode);
      for (let index = 0, quantity = keyNode.length; index < quantity; index += 1) {
        if (Array.isArray(keyNode[index])) {
          throwError(state, "nested arrays are not supported inside keys");
        }
        if (typeof keyNode === "object" && _class(keyNode[index]) === "[object Object]") {
          keyNode[index] = "[object Object]";
        }
      }
    }
    if (typeof keyNode === "object" && _class(keyNode) === "[object Object]") {
      keyNode = "[object Object]";
    }
    keyNode = String(keyNode);
    if (_result === null) {
      _result = {};
    }
    if (keyTag === "tag:yaml.org,2002:merge") {
      if (Array.isArray(valueNode)) {
        if (valueNode.length > 100) {
          throwError(state, "abnormal merge sequence size");
        }
        for (let index = 0, quantity = valueNode.length; index < quantity; index += 1) {
          mergeMappings(state, _result, valueNode[index], overridableKeys);
        }
      } else {
        mergeMappings(state, _result, valueNode, overridableKeys);
      }
    } else {
      if (!state.json && !_hasOwnProperty.call(overridableKeys, keyNode) && _hasOwnProperty.call(_result, keyNode)) {
        state.line = startLine || state.line;
        state.lineStart = startLineStart || state.lineStart;
        state.position = startPos || state.position;
        throwError(state, "duplicated mapping key");
      }
      setProperty(_result, keyNode, valueNode);
      delete overridableKeys[keyNode];
    }
    return _result;
  }
  function readLineBreak(state) {
    const ch = state.input.charCodeAt(state.position);
    if (ch === 10) {
      state.position++;
    } else if (ch === 13) {
      state.position++;
      if (state.input.charCodeAt(state.position) === 10) {
        state.position++;
      }
    } else {
      throwError(state, "a line break is expected");
    }
    state.line += 1;
    state.lineStart = state.position;
    state.firstTabInLine = -1;
  }
  function skipSeparationSpace(state, allowComments, checkIndent) {
    let lineBreaks = 0;
    let ch = state.input.charCodeAt(state.position);
    while (ch !== 0) {
      while (isWhiteSpace(ch)) {
        if (ch === 9 && state.firstTabInLine === -1) {
          state.firstTabInLine = state.position;
        }
        ch = state.input.charCodeAt(++state.position);
      }
      if (allowComments && ch === 35) {
        do {
          ch = state.input.charCodeAt(++state.position);
        } while (ch !== 10 && ch !== 13 && ch !== 0);
      }
      if (isEol(ch)) {
        readLineBreak(state);
        ch = state.input.charCodeAt(state.position);
        lineBreaks++;
        state.lineIndent = 0;
        while (ch === 32) {
          state.lineIndent++;
          ch = state.input.charCodeAt(++state.position);
        }
      } else {
        break;
      }
    }
    if (checkIndent !== -1 && lineBreaks !== 0 && state.lineIndent < checkIndent) {
      throwWarning(state, "deficient indentation");
    }
    return lineBreaks;
  }
  function testDocumentSeparator(state) {
    let _position = state.position;
    let ch = state.input.charCodeAt(_position);
    if ((ch === 45 || ch === 46) && ch === state.input.charCodeAt(_position + 1) && ch === state.input.charCodeAt(_position + 2)) {
      _position += 3;
      ch = state.input.charCodeAt(_position);
      if (ch === 0 || isWsOrEol(ch)) {
        return true;
      }
    }
    return false;
  }
  function writeFoldedLines(state, count) {
    if (count === 1) {
      state.result += " ";
    } else if (count > 1) {
      state.result += common2.repeat("\n", count - 1);
    }
  }
  function readPlainScalar(state, nodeIndent, withinFlowCollection) {
    let captureStart;
    let captureEnd;
    let hasPendingContent;
    let _line;
    let _lineStart;
    let _lineIndent;
    const _kind = state.kind;
    const _result = state.result;
    let ch = state.input.charCodeAt(state.position);
    if (isWsOrEol(ch) || isFlowIndicator(ch) || ch === 35 || ch === 38 || ch === 42 || ch === 33 || ch === 124 || ch === 62 || ch === 39 || ch === 34 || ch === 37 || ch === 64 || ch === 96) {
      return false;
    }
    if (ch === 63 || ch === 45) {
      const following = state.input.charCodeAt(state.position + 1);
      if (isWsOrEol(following) || withinFlowCollection && isFlowIndicator(following)) {
        return false;
      }
    }
    state.kind = "scalar";
    state.result = "";
    captureStart = captureEnd = state.position;
    hasPendingContent = false;
    while (ch !== 0) {
      if (ch === 58) {
        const following = state.input.charCodeAt(state.position + 1);
        if (isWsOrEol(following) || withinFlowCollection && isFlowIndicator(following)) {
          break;
        }
      } else if (ch === 35) {
        const preceding = state.input.charCodeAt(state.position - 1);
        if (isWsOrEol(preceding)) {
          break;
        }
      } else if (state.position === state.lineStart && testDocumentSeparator(state) || withinFlowCollection && isFlowIndicator(ch)) {
        break;
      } else if (isEol(ch)) {
        _line = state.line;
        _lineStart = state.lineStart;
        _lineIndent = state.lineIndent;
        skipSeparationSpace(state, false, -1);
        if (state.lineIndent >= nodeIndent) {
          hasPendingContent = true;
          ch = state.input.charCodeAt(state.position);
          continue;
        } else {
          state.position = captureEnd;
          state.line = _line;
          state.lineStart = _lineStart;
          state.lineIndent = _lineIndent;
          break;
        }
      }
      if (hasPendingContent) {
        captureSegment(state, captureStart, captureEnd, false);
        writeFoldedLines(state, state.line - _line);
        captureStart = captureEnd = state.position;
        hasPendingContent = false;
      }
      if (!isWhiteSpace(ch)) {
        captureEnd = state.position + 1;
      }
      ch = state.input.charCodeAt(++state.position);
    }
    captureSegment(state, captureStart, captureEnd, false);
    if (state.result) {
      return true;
    }
    state.kind = _kind;
    state.result = _result;
    return false;
  }
  function readSingleQuotedScalar(state, nodeIndent) {
    let captureStart;
    let captureEnd;
    let ch = state.input.charCodeAt(state.position);
    if (ch !== 39) {
      return false;
    }
    state.kind = "scalar";
    state.result = "";
    state.position++;
    captureStart = captureEnd = state.position;
    while ((ch = state.input.charCodeAt(state.position)) !== 0) {
      if (ch === 39) {
        captureSegment(state, captureStart, state.position, true);
        ch = state.input.charCodeAt(++state.position);
        if (ch === 39) {
          captureStart = state.position;
          state.position++;
          captureEnd = state.position;
        } else {
          return true;
        }
      } else if (isEol(ch)) {
        captureSegment(state, captureStart, captureEnd, true);
        writeFoldedLines(state, skipSeparationSpace(state, false, nodeIndent));
        captureStart = captureEnd = state.position;
      } else if (state.position === state.lineStart && testDocumentSeparator(state)) {
        throwError(state, "unexpected end of the document within a single quoted scalar");
      } else {
        state.position++;
        if (!isWhiteSpace(ch)) {
          captureEnd = state.position;
        }
      }
    }
    throwError(state, "unexpected end of the stream within a single quoted scalar");
  }
  function readDoubleQuotedScalar(state, nodeIndent) {
    let captureStart;
    let captureEnd;
    let tmp;
    let ch = state.input.charCodeAt(state.position);
    if (ch !== 34) {
      return false;
    }
    state.kind = "scalar";
    state.result = "";
    state.position++;
    captureStart = captureEnd = state.position;
    while ((ch = state.input.charCodeAt(state.position)) !== 0) {
      if (ch === 34) {
        captureSegment(state, captureStart, state.position, true);
        state.position++;
        return true;
      } else if (ch === 92) {
        captureSegment(state, captureStart, state.position, true);
        ch = state.input.charCodeAt(++state.position);
        if (isEol(ch)) {
          skipSeparationSpace(state, false, nodeIndent);
        } else if (ch < 256 && simpleEscapeCheck[ch]) {
          state.result += simpleEscapeMap[ch];
          state.position++;
        } else if ((tmp = escapedHexLen(ch)) > 0) {
          let hexLength = tmp;
          let hexResult = 0;
          for (; hexLength > 0; hexLength--) {
            ch = state.input.charCodeAt(++state.position);
            if ((tmp = fromHexCode(ch)) >= 0) {
              hexResult = (hexResult << 4) + tmp;
            } else {
              throwError(state, "expected hexadecimal character");
            }
          }
          state.result += charFromCodepoint(hexResult);
          state.position++;
        } else {
          throwError(state, "unknown escape sequence");
        }
        captureStart = captureEnd = state.position;
      } else if (isEol(ch)) {
        captureSegment(state, captureStart, captureEnd, true);
        writeFoldedLines(state, skipSeparationSpace(state, false, nodeIndent));
        captureStart = captureEnd = state.position;
      } else if (state.position === state.lineStart && testDocumentSeparator(state)) {
        throwError(state, "unexpected end of the document within a double quoted scalar");
      } else {
        state.position++;
        if (!isWhiteSpace(ch)) {
          captureEnd = state.position;
        }
      }
    }
    throwError(state, "unexpected end of the stream within a double quoted scalar");
  }
  function readFlowCollection(state, nodeIndent) {
    let readNext = true;
    let _line;
    let _lineStart;
    let _pos;
    const _tag = state.tag;
    let _result;
    const _anchor = state.anchor;
    let terminator;
    let isPair;
    let isExplicitPair;
    let isMapping;
    const overridableKeys = /* @__PURE__ */ Object.create(null);
    let keyNode;
    let keyTag;
    let valueNode;
    let ch = state.input.charCodeAt(state.position);
    if (ch === 91) {
      terminator = 93;
      isMapping = false;
      _result = [];
    } else if (ch === 123) {
      terminator = 125;
      isMapping = true;
      _result = {};
    } else {
      return false;
    }
    if (state.anchor !== null) {
      storeAnchor(state, state.anchor, _result);
    }
    ch = state.input.charCodeAt(++state.position);
    while (ch !== 0) {
      skipSeparationSpace(state, true, nodeIndent);
      ch = state.input.charCodeAt(state.position);
      if (ch === terminator) {
        state.position++;
        state.tag = _tag;
        state.anchor = _anchor;
        state.kind = isMapping ? "mapping" : "sequence";
        state.result = _result;
        return true;
      } else if (!readNext) {
        throwError(state, "missed comma between flow collection entries");
      } else if (ch === 44) {
        throwError(state, "expected the node content, but found ','");
      }
      keyTag = keyNode = valueNode = null;
      isPair = isExplicitPair = false;
      if (ch === 63) {
        const following = state.input.charCodeAt(state.position + 1);
        if (isWsOrEol(following)) {
          isPair = isExplicitPair = true;
          state.position++;
          skipSeparationSpace(state, true, nodeIndent);
        }
      }
      _line = state.line;
      _lineStart = state.lineStart;
      _pos = state.position;
      composeNode(state, nodeIndent, CONTEXT_FLOW_IN, false, true);
      keyTag = state.tag;
      keyNode = state.result;
      skipSeparationSpace(state, true, nodeIndent);
      ch = state.input.charCodeAt(state.position);
      if ((isExplicitPair || state.line === _line) && ch === 58) {
        isPair = true;
        ch = state.input.charCodeAt(++state.position);
        skipSeparationSpace(state, true, nodeIndent);
        composeNode(state, nodeIndent, CONTEXT_FLOW_IN, false, true);
        valueNode = state.result;
      }
      if (isMapping) {
        storeMappingPair(state, _result, overridableKeys, keyTag, keyNode, valueNode, _line, _lineStart, _pos);
      } else if (isPair) {
        _result.push(storeMappingPair(state, null, overridableKeys, keyTag, keyNode, valueNode, _line, _lineStart, _pos));
      } else {
        _result.push(keyNode);
      }
      skipSeparationSpace(state, true, nodeIndent);
      ch = state.input.charCodeAt(state.position);
      if (ch === 44) {
        readNext = true;
        ch = state.input.charCodeAt(++state.position);
      } else {
        readNext = false;
      }
    }
    throwError(state, "unexpected end of the stream within a flow collection");
  }
  function readBlockScalar(state, nodeIndent) {
    let folding;
    let chomping = CHOMPING_CLIP;
    let didReadContent = false;
    let detectedIndent = false;
    let textIndent = nodeIndent;
    let emptyLines = 0;
    let atMoreIndented = false;
    let tmp;
    let ch = state.input.charCodeAt(state.position);
    if (ch === 124) {
      folding = false;
    } else if (ch === 62) {
      folding = true;
    } else {
      return false;
    }
    state.kind = "scalar";
    state.result = "";
    while (ch !== 0) {
      ch = state.input.charCodeAt(++state.position);
      if (ch === 43 || ch === 45) {
        if (CHOMPING_CLIP === chomping) {
          chomping = ch === 43 ? CHOMPING_KEEP : CHOMPING_STRIP;
        } else {
          throwError(state, "repeat of a chomping mode identifier");
        }
      } else if ((tmp = fromDecimalCode(ch)) >= 0) {
        if (tmp === 0) {
          throwError(state, "bad explicit indentation width of a block scalar; it cannot be less than one");
        } else if (!detectedIndent) {
          textIndent = nodeIndent + tmp - 1;
          detectedIndent = true;
        } else {
          throwError(state, "repeat of an indentation width identifier");
        }
      } else {
        break;
      }
    }
    if (isWhiteSpace(ch)) {
      do {
        ch = state.input.charCodeAt(++state.position);
      } while (isWhiteSpace(ch));
      if (ch === 35) {
        do {
          ch = state.input.charCodeAt(++state.position);
        } while (!isEol(ch) && ch !== 0);
      }
    }
    while (ch !== 0) {
      readLineBreak(state);
      state.lineIndent = 0;
      ch = state.input.charCodeAt(state.position);
      while ((!detectedIndent || state.lineIndent < textIndent) && ch === 32) {
        state.lineIndent++;
        ch = state.input.charCodeAt(++state.position);
      }
      if (!detectedIndent && state.lineIndent > textIndent) {
        textIndent = state.lineIndent;
      }
      if (isEol(ch)) {
        emptyLines++;
        continue;
      }
      if (!detectedIndent && textIndent === 0) {
        throwError(state, "missing indentation for block scalar");
      }
      if (state.lineIndent < textIndent) {
        if (chomping === CHOMPING_KEEP) {
          state.result += common2.repeat("\n", didReadContent ? 1 + emptyLines : emptyLines);
        } else if (chomping === CHOMPING_CLIP) {
          if (didReadContent) {
            state.result += "\n";
          }
        }
        break;
      }
      if (folding) {
        if (isWhiteSpace(ch)) {
          atMoreIndented = true;
          state.result += common2.repeat("\n", didReadContent ? 1 + emptyLines : emptyLines);
        } else if (atMoreIndented) {
          atMoreIndented = false;
          state.result += common2.repeat("\n", emptyLines + 1);
        } else if (emptyLines === 0) {
          if (didReadContent) {
            state.result += " ";
          }
        } else {
          state.result += common2.repeat("\n", emptyLines);
        }
      } else {
        state.result += common2.repeat("\n", didReadContent ? 1 + emptyLines : emptyLines);
      }
      didReadContent = true;
      detectedIndent = true;
      emptyLines = 0;
      const captureStart = state.position;
      while (!isEol(ch) && ch !== 0) {
        ch = state.input.charCodeAt(++state.position);
      }
      captureSegment(state, captureStart, state.position, false);
    }
    return true;
  }
  function readBlockSequence(state, nodeIndent) {
    const _tag = state.tag;
    const _anchor = state.anchor;
    const _result = [];
    let detected = false;
    if (state.firstTabInLine !== -1) return false;
    if (state.anchor !== null) {
      storeAnchor(state, state.anchor, _result);
    }
    let ch = state.input.charCodeAt(state.position);
    while (ch !== 0) {
      if (state.firstTabInLine !== -1) {
        state.position = state.firstTabInLine;
        throwError(state, "tab characters must not be used in indentation");
      }
      if (ch !== 45) {
        break;
      }
      const following = state.input.charCodeAt(state.position + 1);
      if (!isWsOrEol(following)) {
        break;
      }
      detected = true;
      state.position++;
      if (skipSeparationSpace(state, true, -1)) {
        if (state.lineIndent <= nodeIndent) {
          _result.push(null);
          ch = state.input.charCodeAt(state.position);
          continue;
        }
      }
      const _line = state.line;
      composeNode(state, nodeIndent, CONTEXT_BLOCK_IN, false, true);
      _result.push(state.result);
      skipSeparationSpace(state, true, -1);
      ch = state.input.charCodeAt(state.position);
      if ((state.line === _line || state.lineIndent > nodeIndent) && ch !== 0) {
        throwError(state, "bad indentation of a sequence entry");
      } else if (state.lineIndent < nodeIndent) {
        break;
      }
    }
    if (detected) {
      state.tag = _tag;
      state.anchor = _anchor;
      state.kind = "sequence";
      state.result = _result;
      return true;
    }
    return false;
  }
  function readBlockMapping(state, nodeIndent, flowIndent) {
    let allowCompact;
    let _keyLine;
    let _keyLineStart;
    let _keyPos;
    const _tag = state.tag;
    const _anchor = state.anchor;
    const _result = {};
    const overridableKeys = /* @__PURE__ */ Object.create(null);
    let keyTag = null;
    let keyNode = null;
    let valueNode = null;
    let atExplicitKey = false;
    let detected = false;
    if (state.firstTabInLine !== -1) return false;
    if (state.anchor !== null) {
      storeAnchor(state, state.anchor, _result);
    }
    let ch = state.input.charCodeAt(state.position);
    while (ch !== 0) {
      if (!atExplicitKey && state.firstTabInLine !== -1) {
        state.position = state.firstTabInLine;
        throwError(state, "tab characters must not be used in indentation");
      }
      const following = state.input.charCodeAt(state.position + 1);
      const _line = state.line;
      if ((ch === 63 || ch === 58) && isWsOrEol(following)) {
        if (ch === 63) {
          if (atExplicitKey) {
            storeMappingPair(state, _result, overridableKeys, keyTag, keyNode, null, _keyLine, _keyLineStart, _keyPos);
            keyTag = keyNode = valueNode = null;
          }
          detected = true;
          atExplicitKey = true;
          allowCompact = true;
        } else if (atExplicitKey) {
          atExplicitKey = false;
          allowCompact = true;
        } else {
          throwError(state, "incomplete explicit mapping pair; a key node is missed; or followed by a non-tabulated empty line");
        }
        state.position += 1;
        ch = following;
      } else {
        _keyLine = state.line;
        _keyLineStart = state.lineStart;
        _keyPos = state.position;
        if (!composeNode(state, flowIndent, CONTEXT_FLOW_OUT, false, true)) {
          break;
        }
        if (state.line === _line) {
          ch = state.input.charCodeAt(state.position);
          while (isWhiteSpace(ch)) {
            ch = state.input.charCodeAt(++state.position);
          }
          if (ch === 58) {
            ch = state.input.charCodeAt(++state.position);
            if (!isWsOrEol(ch)) {
              throwError(state, "a whitespace character is expected after the key-value separator within a block mapping");
            }
            if (atExplicitKey) {
              storeMappingPair(state, _result, overridableKeys, keyTag, keyNode, null, _keyLine, _keyLineStart, _keyPos);
              keyTag = keyNode = valueNode = null;
            }
            detected = true;
            atExplicitKey = false;
            allowCompact = false;
            keyTag = state.tag;
            keyNode = state.result;
          } else if (detected) {
            throwError(state, "can not read an implicit mapping pair; a colon is missed");
          } else {
            state.tag = _tag;
            state.anchor = _anchor;
            return true;
          }
        } else if (detected) {
          throwError(state, "can not read a block mapping entry; a multiline key may not be an implicit key");
        } else {
          state.tag = _tag;
          state.anchor = _anchor;
          return true;
        }
      }
      if (state.line === _line || state.lineIndent > nodeIndent) {
        if (atExplicitKey) {
          _keyLine = state.line;
          _keyLineStart = state.lineStart;
          _keyPos = state.position;
        }
        if (composeNode(state, nodeIndent, CONTEXT_BLOCK_OUT, true, allowCompact)) {
          if (atExplicitKey) {
            keyNode = state.result;
          } else {
            valueNode = state.result;
          }
        }
        if (!atExplicitKey) {
          storeMappingPair(state, _result, overridableKeys, keyTag, keyNode, valueNode, _keyLine, _keyLineStart, _keyPos);
          keyTag = keyNode = valueNode = null;
        }
        skipSeparationSpace(state, true, -1);
        ch = state.input.charCodeAt(state.position);
      }
      if ((state.line === _line || state.lineIndent > nodeIndent) && ch !== 0) {
        throwError(state, "bad indentation of a mapping entry");
      } else if (state.lineIndent < nodeIndent) {
        break;
      }
    }
    if (atExplicitKey) {
      storeMappingPair(state, _result, overridableKeys, keyTag, keyNode, null, _keyLine, _keyLineStart, _keyPos);
    }
    if (detected) {
      state.tag = _tag;
      state.anchor = _anchor;
      state.kind = "mapping";
      state.result = _result;
    }
    return detected;
  }
  function readTagProperty(state) {
    let isVerbatim = false;
    let isNamed = false;
    let tagHandle;
    let tagName;
    let ch = state.input.charCodeAt(state.position);
    if (ch !== 33) return false;
    if (state.tag !== null) {
      throwError(state, "duplication of a tag property");
    }
    ch = state.input.charCodeAt(++state.position);
    if (ch === 60) {
      isVerbatim = true;
      ch = state.input.charCodeAt(++state.position);
    } else if (ch === 33) {
      isNamed = true;
      tagHandle = "!!";
      ch = state.input.charCodeAt(++state.position);
    } else {
      tagHandle = "!";
    }
    let _position = state.position;
    if (isVerbatim) {
      do {
        ch = state.input.charCodeAt(++state.position);
      } while (ch !== 0 && ch !== 62);
      if (state.position < state.length) {
        tagName = state.input.slice(_position, state.position);
        ch = state.input.charCodeAt(++state.position);
      } else {
        throwError(state, "unexpected end of the stream within a verbatim tag");
      }
    } else {
      while (ch !== 0 && !isWsOrEol(ch)) {
        if (ch === 33) {
          if (!isNamed) {
            tagHandle = state.input.slice(_position - 1, state.position + 1);
            if (!PATTERN_TAG_HANDLE.test(tagHandle)) {
              throwError(state, "named tag handle cannot contain such characters");
            }
            isNamed = true;
            _position = state.position + 1;
          } else {
            throwError(state, "tag suffix cannot contain exclamation marks");
          }
        }
        ch = state.input.charCodeAt(++state.position);
      }
      tagName = state.input.slice(_position, state.position);
      if (PATTERN_FLOW_INDICATORS.test(tagName)) {
        throwError(state, "tag suffix cannot contain flow indicator characters");
      }
    }
    if (tagName && !PATTERN_TAG_URI.test(tagName)) {
      throwError(state, "tag name cannot contain such characters: " + tagName);
    }
    try {
      tagName = decodeURIComponent(tagName);
    } catch (err2) {
      throwError(state, "tag name is malformed: " + tagName);
    }
    if (isVerbatim) {
      state.tag = tagName;
    } else if (_hasOwnProperty.call(state.tagMap, tagHandle)) {
      state.tag = state.tagMap[tagHandle] + tagName;
    } else if (tagHandle === "!") {
      state.tag = "!" + tagName;
    } else if (tagHandle === "!!") {
      state.tag = "tag:yaml.org,2002:" + tagName;
    } else {
      throwError(state, 'undeclared tag handle "' + tagHandle + '"');
    }
    return true;
  }
  function readAnchorProperty(state) {
    let ch = state.input.charCodeAt(state.position);
    if (ch !== 38) return false;
    if (state.anchor !== null) {
      throwError(state, "duplication of an anchor property");
    }
    ch = state.input.charCodeAt(++state.position);
    const _position = state.position;
    while (ch !== 0 && !isWsOrEol(ch) && !isFlowIndicator(ch)) {
      ch = state.input.charCodeAt(++state.position);
    }
    if (state.position === _position) {
      throwError(state, "name of an anchor node must contain at least one character");
    }
    state.anchor = state.input.slice(_position, state.position);
    return true;
  }
  function readAlias(state) {
    let ch = state.input.charCodeAt(state.position);
    if (ch !== 42) return false;
    ch = state.input.charCodeAt(++state.position);
    const _position = state.position;
    while (ch !== 0 && !isWsOrEol(ch) && !isFlowIndicator(ch)) {
      ch = state.input.charCodeAt(++state.position);
    }
    if (state.position === _position) {
      throwError(state, "name of an alias node must contain at least one character");
    }
    const alias = state.input.slice(_position, state.position);
    if (!_hasOwnProperty.call(state.anchorMap, alias)) {
      throwError(state, 'unidentified alias "' + alias + '"');
    }
    state.result = state.anchorMap[alias];
    skipSeparationSpace(state, true, -1);
    return true;
  }
  function tryReadBlockMappingFromProperty(state, propertyStart, nodeIndent, flowIndent) {
    const fallbackState = snapshotState(state);
    beginAnchorTransaction(state);
    restoreState(state, propertyStart);
    state.tag = null;
    state.anchor = null;
    state.kind = null;
    state.result = null;
    if (readBlockMapping(state, nodeIndent, flowIndent) && state.kind === "mapping") {
      commitAnchorTransaction(state);
      return true;
    }
    rollbackAnchorTransaction(state);
    restoreState(state, fallbackState);
    return false;
  }
  function composeNode(state, parentIndent, nodeContext, allowToSeek, allowCompact) {
    let allowBlockScalars;
    let allowBlockCollections;
    let indentStatus = 1;
    let atNewLine = false;
    let hasContent = false;
    let propertyStart = null;
    let type2;
    let flowIndent;
    let blockIndent;
    if (state.depth >= state.maxDepth) {
      throwError(state, "nesting exceeded maxDepth (" + state.maxDepth + ")");
    }
    state.depth += 1;
    if (state.listener !== null) {
      state.listener("open", state);
    }
    state.tag = null;
    state.anchor = null;
    state.kind = null;
    state.result = null;
    const allowBlockStyles = allowBlockScalars = allowBlockCollections = CONTEXT_BLOCK_OUT === nodeContext || CONTEXT_BLOCK_IN === nodeContext;
    if (allowToSeek) {
      if (skipSeparationSpace(state, true, -1)) {
        atNewLine = true;
        if (state.lineIndent > parentIndent) {
          indentStatus = 1;
        } else if (state.lineIndent === parentIndent) {
          indentStatus = 0;
        } else if (state.lineIndent < parentIndent) {
          indentStatus = -1;
        }
      }
    }
    if (indentStatus === 1) {
      while (true) {
        const ch = state.input.charCodeAt(state.position);
        const propertyState = snapshotState(state);
        if (atNewLine && (ch === 33 && state.tag !== null || ch === 38 && state.anchor !== null)) {
          break;
        }
        if (!readTagProperty(state) && !readAnchorProperty(state)) {
          break;
        }
        if (propertyStart === null) {
          propertyStart = propertyState;
        }
        if (skipSeparationSpace(state, true, -1)) {
          atNewLine = true;
          allowBlockCollections = allowBlockStyles;
          if (state.lineIndent > parentIndent) {
            indentStatus = 1;
          } else if (state.lineIndent === parentIndent) {
            indentStatus = 0;
          } else if (state.lineIndent < parentIndent) {
            indentStatus = -1;
          }
        } else {
          allowBlockCollections = false;
        }
      }
    }
    if (allowBlockCollections) {
      allowBlockCollections = atNewLine || allowCompact;
    }
    if (indentStatus === 1 || CONTEXT_BLOCK_OUT === nodeContext) {
      if (CONTEXT_FLOW_IN === nodeContext || CONTEXT_FLOW_OUT === nodeContext) {
        flowIndent = parentIndent;
      } else {
        flowIndent = parentIndent + 1;
      }
      blockIndent = state.position - state.lineStart;
      if (indentStatus === 1) {
        if (allowBlockCollections && (readBlockSequence(state, blockIndent) || readBlockMapping(state, blockIndent, flowIndent)) || readFlowCollection(state, flowIndent)) {
          hasContent = true;
        } else {
          const ch = state.input.charCodeAt(state.position);
          if (propertyStart !== null && allowBlockStyles && !allowBlockCollections && ch !== 124 && ch !== 62 && tryReadBlockMappingFromProperty(
            state,
            propertyStart,
            propertyStart.position - propertyStart.lineStart,
            flowIndent
          )) {
            hasContent = true;
          } else if (allowBlockScalars && readBlockScalar(state, flowIndent) || readSingleQuotedScalar(state, flowIndent) || readDoubleQuotedScalar(state, flowIndent)) {
            hasContent = true;
          } else if (readAlias(state)) {
            hasContent = true;
            if (state.tag !== null || state.anchor !== null) {
              throwError(state, "alias node should not have any properties");
            }
          } else if (readPlainScalar(state, flowIndent, CONTEXT_FLOW_IN === nodeContext)) {
            hasContent = true;
            if (state.tag === null) {
              state.tag = "?";
            }
          }
          if (state.anchor !== null) {
            storeAnchor(state, state.anchor, state.result);
          }
        }
      } else if (indentStatus === 0) {
        hasContent = allowBlockCollections && readBlockSequence(state, blockIndent);
      }
    }
    if (state.tag === null) {
      if (state.anchor !== null) {
        storeAnchor(state, state.anchor, state.result);
      }
    } else if (state.tag === "?") {
      if (state.result !== null && state.kind !== "scalar") {
        throwError(state, 'unacceptable node kind for !<?> tag; it should be "scalar", not "' + state.kind + '"');
      }
      for (let typeIndex = 0, typeQuantity = state.implicitTypes.length; typeIndex < typeQuantity; typeIndex += 1) {
        type2 = state.implicitTypes[typeIndex];
        if (type2.resolve(state.result)) {
          state.result = type2.construct(state.result);
          state.tag = type2.tag;
          if (state.anchor !== null) {
            storeAnchor(state, state.anchor, state.result);
          }
          break;
        }
      }
    } else if (state.tag !== "!") {
      if (_hasOwnProperty.call(state.typeMap[state.kind || "fallback"], state.tag)) {
        type2 = state.typeMap[state.kind || "fallback"][state.tag];
      } else {
        type2 = null;
        const typeList = state.typeMap.multi[state.kind || "fallback"];
        for (let typeIndex = 0, typeQuantity = typeList.length; typeIndex < typeQuantity; typeIndex += 1) {
          if (state.tag.slice(0, typeList[typeIndex].tag.length) === typeList[typeIndex].tag) {
            type2 = typeList[typeIndex];
            break;
          }
        }
      }
      if (!type2) {
        throwError(state, "unknown tag !<" + state.tag + ">");
      }
      if (state.result !== null && type2.kind !== state.kind) {
        throwError(state, "unacceptable node kind for !<" + state.tag + '> tag; it should be "' + type2.kind + '", not "' + state.kind + '"');
      }
      if (!type2.resolve(state.result, state.tag)) {
        throwError(state, "cannot resolve a node with !<" + state.tag + "> explicit tag");
      } else {
        state.result = type2.construct(state.result, state.tag);
        if (state.anchor !== null) {
          storeAnchor(state, state.anchor, state.result);
        }
      }
    }
    if (state.listener !== null) {
      state.listener("close", state);
    }
    state.depth -= 1;
    return state.tag !== null || state.anchor !== null || hasContent;
  }
  function readDocument(state) {
    const documentStart = state.position;
    let hasDirectives = false;
    let ch;
    state.version = null;
    state.checkLineBreaks = state.legacy;
    state.tagMap = /* @__PURE__ */ Object.create(null);
    state.anchorMap = /* @__PURE__ */ Object.create(null);
    while ((ch = state.input.charCodeAt(state.position)) !== 0) {
      skipSeparationSpace(state, true, -1);
      ch = state.input.charCodeAt(state.position);
      if (state.lineIndent > 0 || ch !== 37) {
        break;
      }
      hasDirectives = true;
      ch = state.input.charCodeAt(++state.position);
      let _position = state.position;
      while (ch !== 0 && !isWsOrEol(ch)) {
        ch = state.input.charCodeAt(++state.position);
      }
      const directiveName = state.input.slice(_position, state.position);
      const directiveArgs = [];
      if (directiveName.length < 1) {
        throwError(state, "directive name must not be less than one character in length");
      }
      while (ch !== 0) {
        while (isWhiteSpace(ch)) {
          ch = state.input.charCodeAt(++state.position);
        }
        if (ch === 35) {
          do {
            ch = state.input.charCodeAt(++state.position);
          } while (ch !== 0 && !isEol(ch));
          break;
        }
        if (isEol(ch)) break;
        _position = state.position;
        while (ch !== 0 && !isWsOrEol(ch)) {
          ch = state.input.charCodeAt(++state.position);
        }
        directiveArgs.push(state.input.slice(_position, state.position));
      }
      if (ch !== 0) readLineBreak(state);
      if (_hasOwnProperty.call(directiveHandlers, directiveName)) {
        directiveHandlers[directiveName](state, directiveName, directiveArgs);
      } else {
        throwWarning(state, 'unknown document directive "' + directiveName + '"');
      }
    }
    skipSeparationSpace(state, true, -1);
    if (state.lineIndent === 0 && state.input.charCodeAt(state.position) === 45 && state.input.charCodeAt(state.position + 1) === 45 && state.input.charCodeAt(state.position + 2) === 45) {
      state.position += 3;
      skipSeparationSpace(state, true, -1);
    } else if (hasDirectives) {
      throwError(state, "directives end mark is expected");
    }
    composeNode(state, state.lineIndent - 1, CONTEXT_BLOCK_OUT, false, true);
    skipSeparationSpace(state, true, -1);
    if (state.checkLineBreaks && PATTERN_NON_ASCII_LINE_BREAKS.test(state.input.slice(documentStart, state.position))) {
      throwWarning(state, "non-ASCII line breaks are interpreted as content");
    }
    state.documents.push(state.result);
    if (state.position === state.lineStart && testDocumentSeparator(state)) {
      if (state.input.charCodeAt(state.position) === 46) {
        state.position += 3;
        skipSeparationSpace(state, true, -1);
      }
      return;
    }
    if (state.position < state.length - 1) {
      throwError(state, "end of the stream or a document separator is expected");
    }
  }
  function loadDocuments(input, options) {
    input = String(input);
    options = options || {};
    if (input.length !== 0) {
      if (input.charCodeAt(input.length - 1) !== 10 && input.charCodeAt(input.length - 1) !== 13) {
        input += "\n";
      }
      if (input.charCodeAt(0) === 65279) {
        input = input.slice(1);
      }
    }
    const state = new State(input, options);
    const nullpos = input.indexOf("\0");
    if (nullpos !== -1) {
      state.position = nullpos;
      throwError(state, "null byte is not allowed in input");
    }
    state.input += "\0";
    while (state.input.charCodeAt(state.position) === 32) {
      state.lineIndent += 1;
      state.position += 1;
    }
    while (state.position < state.length - 1) {
      readDocument(state);
    }
    return state.documents;
  }
  function loadAll2(input, iterator, options) {
    if (iterator !== null && typeof iterator === "object" && typeof options === "undefined") {
      options = iterator;
      iterator = null;
    }
    const documents = loadDocuments(input, options);
    if (typeof iterator !== "function") {
      return documents;
    }
    for (let index = 0, length = documents.length; index < length; index += 1) {
      iterator(documents[index]);
    }
  }
  function load2(input, options) {
    const documents = loadDocuments(input, options);
    if (documents.length === 0) {
      return void 0;
    } else if (documents.length === 1) {
      return documents[0];
    }
    throw new YAMLException2("expected a single document in the stream, but found more");
  }
  loader.loadAll = loadAll2;
  loader.load = load2;
  return loader;
}
var dumper = {};
var hasRequiredDumper;
function requireDumper() {
  if (hasRequiredDumper) return dumper;
  hasRequiredDumper = 1;
  const common2 = requireCommon();
  const YAMLException2 = requireException();
  const DEFAULT_SCHEMA2 = require_default();
  const _toString = Object.prototype.toString;
  const _hasOwnProperty = Object.prototype.hasOwnProperty;
  const CHAR_BOM = 65279;
  const CHAR_TAB = 9;
  const CHAR_LINE_FEED = 10;
  const CHAR_CARRIAGE_RETURN = 13;
  const CHAR_SPACE = 32;
  const CHAR_EXCLAMATION = 33;
  const CHAR_DOUBLE_QUOTE = 34;
  const CHAR_SHARP = 35;
  const CHAR_PERCENT = 37;
  const CHAR_AMPERSAND = 38;
  const CHAR_SINGLE_QUOTE = 39;
  const CHAR_ASTERISK = 42;
  const CHAR_COMMA = 44;
  const CHAR_MINUS = 45;
  const CHAR_COLON = 58;
  const CHAR_EQUALS = 61;
  const CHAR_GREATER_THAN = 62;
  const CHAR_QUESTION = 63;
  const CHAR_COMMERCIAL_AT = 64;
  const CHAR_LEFT_SQUARE_BRACKET = 91;
  const CHAR_RIGHT_SQUARE_BRACKET = 93;
  const CHAR_GRAVE_ACCENT = 96;
  const CHAR_LEFT_CURLY_BRACKET = 123;
  const CHAR_VERTICAL_LINE = 124;
  const CHAR_RIGHT_CURLY_BRACKET = 125;
  const ESCAPE_SEQUENCES = {};
  ESCAPE_SEQUENCES[0] = "\\0";
  ESCAPE_SEQUENCES[7] = "\\a";
  ESCAPE_SEQUENCES[8] = "\\b";
  ESCAPE_SEQUENCES[9] = "\\t";
  ESCAPE_SEQUENCES[10] = "\\n";
  ESCAPE_SEQUENCES[11] = "\\v";
  ESCAPE_SEQUENCES[12] = "\\f";
  ESCAPE_SEQUENCES[13] = "\\r";
  ESCAPE_SEQUENCES[27] = "\\e";
  ESCAPE_SEQUENCES[34] = '\\"';
  ESCAPE_SEQUENCES[92] = "\\\\";
  ESCAPE_SEQUENCES[133] = "\\N";
  ESCAPE_SEQUENCES[160] = "\\_";
  ESCAPE_SEQUENCES[8232] = "\\L";
  ESCAPE_SEQUENCES[8233] = "\\P";
  const DEPRECATED_BOOLEANS_SYNTAX = [
    "y",
    "Y",
    "yes",
    "Yes",
    "YES",
    "on",
    "On",
    "ON",
    "n",
    "N",
    "no",
    "No",
    "NO",
    "off",
    "Off",
    "OFF"
  ];
  const DEPRECATED_BASE60_SYNTAX = /^[-+]?[0-9_]+(?::[0-9_]+)+(?:\.[0-9_]*)?$/;
  function compileStyleMap(schema2, map2) {
    if (map2 === null) return {};
    const result = {};
    const keys = Object.keys(map2);
    for (let index = 0, length = keys.length; index < length; index += 1) {
      let tag = keys[index];
      let style = String(map2[tag]);
      if (tag.slice(0, 2) === "!!") {
        tag = "tag:yaml.org,2002:" + tag.slice(2);
      }
      const type2 = schema2.compiledTypeMap["fallback"][tag];
      if (type2 && _hasOwnProperty.call(type2.styleAliases, style)) {
        style = type2.styleAliases[style];
      }
      result[tag] = style;
    }
    return result;
  }
  function encodeHex(character) {
    let handle;
    let length;
    const string = character.toString(16).toUpperCase();
    if (character <= 255) {
      handle = "x";
      length = 2;
    } else if (character <= 65535) {
      handle = "u";
      length = 4;
    } else if (character <= 4294967295) {
      handle = "U";
      length = 8;
    } else {
      throw new YAMLException2("code point within a string may not be greater than 0xFFFFFFFF");
    }
    return "\\" + handle + common2.repeat("0", length - string.length) + string;
  }
  const QUOTING_TYPE_SINGLE = 1;
  const QUOTING_TYPE_DOUBLE = 2;
  function State(options) {
    this.schema = options["schema"] || DEFAULT_SCHEMA2;
    this.indent = Math.max(1, options["indent"] || 2);
    this.noArrayIndent = options["noArrayIndent"] || false;
    this.skipInvalid = options["skipInvalid"] || false;
    this.flowLevel = common2.isNothing(options["flowLevel"]) ? -1 : options["flowLevel"];
    this.styleMap = compileStyleMap(this.schema, options["styles"] || null);
    this.sortKeys = options["sortKeys"] || false;
    this.lineWidth = options["lineWidth"] || 80;
    this.noRefs = options["noRefs"] || false;
    this.noCompatMode = options["noCompatMode"] || false;
    this.condenseFlow = options["condenseFlow"] || false;
    this.quotingType = options["quotingType"] === '"' ? QUOTING_TYPE_DOUBLE : QUOTING_TYPE_SINGLE;
    this.forceQuotes = options["forceQuotes"] || false;
    this.replacer = typeof options["replacer"] === "function" ? options["replacer"] : null;
    this.implicitTypes = this.schema.compiledImplicit;
    this.explicitTypes = this.schema.compiledExplicit;
    this.tag = null;
    this.result = "";
    this.duplicates = [];
    this.usedDuplicates = null;
  }
  function indentString(string, spaces) {
    const ind = common2.repeat(" ", spaces);
    let position = 0;
    let result = "";
    const length = string.length;
    while (position < length) {
      let line;
      const next = string.indexOf("\n", position);
      if (next === -1) {
        line = string.slice(position);
        position = length;
      } else {
        line = string.slice(position, next + 1);
        position = next + 1;
      }
      if (line.length && line !== "\n") result += ind;
      result += line;
    }
    return result;
  }
  function generateNextLine(state, level) {
    return "\n" + common2.repeat(" ", state.indent * level);
  }
  function testImplicitResolving(state, str2) {
    for (let index = 0, length = state.implicitTypes.length; index < length; index += 1) {
      const type2 = state.implicitTypes[index];
      if (type2.resolve(str2)) {
        return true;
      }
    }
    return false;
  }
  function isWhitespace(c) {
    return c === CHAR_SPACE || c === CHAR_TAB;
  }
  function isPrintable(c) {
    return c >= 32 && c <= 126 || c >= 161 && c <= 55295 && c !== 8232 && c !== 8233 || c >= 57344 && c <= 65533 && c !== CHAR_BOM || c >= 65536 && c <= 1114111;
  }
  function isNsCharOrWhitespace(c) {
    return isPrintable(c) && c !== CHAR_BOM && // - b-char
    c !== CHAR_CARRIAGE_RETURN && c !== CHAR_LINE_FEED;
  }
  function isPlainSafe(c, prev, inblock) {
    const cIsNsCharOrWhitespace = isNsCharOrWhitespace(c);
    const cIsNsChar = cIsNsCharOrWhitespace && !isWhitespace(c);
    return (
      // ns-plain-safe
      (inblock ? cIsNsCharOrWhitespace : cIsNsCharOrWhitespace && // - c-flow-indicator
      c !== CHAR_COMMA && c !== CHAR_LEFT_SQUARE_BRACKET && c !== CHAR_RIGHT_SQUARE_BRACKET && c !== CHAR_LEFT_CURLY_BRACKET && c !== CHAR_RIGHT_CURLY_BRACKET) && // ns-plain-char
      c !== CHAR_SHARP && // false on '#'
      !(prev === CHAR_COLON && !cIsNsChar) || // false on ': '
      isNsCharOrWhitespace(prev) && !isWhitespace(prev) && c === CHAR_SHARP || // change to true on '[^ ]#'
      prev === CHAR_COLON && cIsNsChar
    );
  }
  function isPlainSafeFirst(c) {
    return isPrintable(c) && c !== CHAR_BOM && !isWhitespace(c) && // - s-white
    // - (c-indicator ::=
    // “-” | “?” | “:” | “,” | “[” | “]” | “{” | “}”
    c !== CHAR_MINUS && c !== CHAR_QUESTION && c !== CHAR_COLON && c !== CHAR_COMMA && c !== CHAR_LEFT_SQUARE_BRACKET && c !== CHAR_RIGHT_SQUARE_BRACKET && c !== CHAR_LEFT_CURLY_BRACKET && c !== CHAR_RIGHT_CURLY_BRACKET && // | “#” | “&” | “*” | “!” | “|” | “=” | “>” | “'” | “"”
    c !== CHAR_SHARP && c !== CHAR_AMPERSAND && c !== CHAR_ASTERISK && c !== CHAR_EXCLAMATION && c !== CHAR_VERTICAL_LINE && c !== CHAR_EQUALS && c !== CHAR_GREATER_THAN && c !== CHAR_SINGLE_QUOTE && c !== CHAR_DOUBLE_QUOTE && // | “%” | “@” | “`”)
    c !== CHAR_PERCENT && c !== CHAR_COMMERCIAL_AT && c !== CHAR_GRAVE_ACCENT;
  }
  function isPlainSafeLast(c) {
    return !isWhitespace(c) && c !== CHAR_COLON;
  }
  function codePointAt(string, pos) {
    const first = string.charCodeAt(pos);
    let second;
    if (first >= 55296 && first <= 56319 && pos + 1 < string.length) {
      second = string.charCodeAt(pos + 1);
      if (second >= 56320 && second <= 57343) {
        return (first - 55296) * 1024 + second - 56320 + 65536;
      }
    }
    return first;
  }
  function needIndentIndicator(string) {
    const leadingSpaceRe = /^\n* /;
    return leadingSpaceRe.test(string);
  }
  const STYLE_PLAIN = 1;
  const STYLE_SINGLE = 2;
  const STYLE_LITERAL = 3;
  const STYLE_FOLDED = 4;
  const STYLE_DOUBLE = 5;
  function chooseScalarStyle(string, singleLineOnly, indentPerLevel, lineWidth, testAmbiguousType, quotingType, forceQuotes, inblock) {
    let i;
    let char = 0;
    let prevChar = null;
    let hasLineBreak = false;
    let hasFoldableLine = false;
    const shouldTrackWidth = lineWidth !== -1;
    let previousLineBreak = -1;
    let plain = isPlainSafeFirst(codePointAt(string, 0)) && isPlainSafeLast(codePointAt(string, string.length - 1));
    if (singleLineOnly || forceQuotes) {
      for (i = 0; i < string.length; char >= 65536 ? i += 2 : i++) {
        char = codePointAt(string, i);
        if (!isPrintable(char)) {
          return STYLE_DOUBLE;
        }
        plain = plain && isPlainSafe(char, prevChar, inblock);
        prevChar = char;
      }
    } else {
      for (i = 0; i < string.length; char >= 65536 ? i += 2 : i++) {
        char = codePointAt(string, i);
        if (char === CHAR_LINE_FEED) {
          hasLineBreak = true;
          if (shouldTrackWidth) {
            hasFoldableLine = hasFoldableLine || // Foldable line = too long, and not more-indented.
            i - previousLineBreak - 1 > lineWidth && string[previousLineBreak + 1] !== " ";
            previousLineBreak = i;
          }
        } else if (!isPrintable(char)) {
          return STYLE_DOUBLE;
        }
        plain = plain && isPlainSafe(char, prevChar, inblock);
        prevChar = char;
      }
      hasFoldableLine = hasFoldableLine || shouldTrackWidth && (i - previousLineBreak - 1 > lineWidth && string[previousLineBreak + 1] !== " ");
    }
    if (!hasLineBreak && !hasFoldableLine) {
      if (plain && !forceQuotes && !testAmbiguousType(string)) {
        return STYLE_PLAIN;
      }
      return quotingType === QUOTING_TYPE_DOUBLE ? STYLE_DOUBLE : STYLE_SINGLE;
    }
    if (indentPerLevel > 9 && needIndentIndicator(string)) {
      return STYLE_DOUBLE;
    }
    if (!forceQuotes) {
      return hasFoldableLine ? STYLE_FOLDED : STYLE_LITERAL;
    }
    return quotingType === QUOTING_TYPE_DOUBLE ? STYLE_DOUBLE : STYLE_SINGLE;
  }
  function writeScalar(state, string, level, iskey, inblock) {
    state.dump = (function() {
      if (string.length === 0) {
        return state.quotingType === QUOTING_TYPE_DOUBLE ? '""' : "''";
      }
      if (!state.noCompatMode) {
        if (DEPRECATED_BOOLEANS_SYNTAX.indexOf(string) !== -1 || DEPRECATED_BASE60_SYNTAX.test(string)) {
          return state.quotingType === QUOTING_TYPE_DOUBLE ? '"' + string + '"' : "'" + string + "'";
        }
      }
      const indent = state.indent * Math.max(1, level);
      const lineWidth = state.lineWidth === -1 ? -1 : Math.max(Math.min(state.lineWidth, 40), state.lineWidth - indent);
      const singleLineOnly = iskey || // No block styles in flow mode.
      state.flowLevel > -1 && level >= state.flowLevel;
      function testAmbiguity(string2) {
        return testImplicitResolving(state, string2);
      }
      switch (chooseScalarStyle(
        string,
        singleLineOnly,
        state.indent,
        lineWidth,
        testAmbiguity,
        state.quotingType,
        state.forceQuotes && !iskey,
        inblock
      )) {
        case STYLE_PLAIN:
          return string;
        case STYLE_SINGLE:
          return "'" + string.replace(/'/g, "''") + "'";
        case STYLE_LITERAL:
          return "|" + blockHeader(string, state.indent) + dropEndingNewline(indentString(string, indent));
        case STYLE_FOLDED:
          return ">" + blockHeader(string, state.indent) + dropEndingNewline(indentString(foldString(string, lineWidth), indent));
        case STYLE_DOUBLE:
          return '"' + escapeString(string) + '"';
        default:
          throw new YAMLException2("impossible error: invalid scalar style");
      }
    })();
  }
  function blockHeader(string, indentPerLevel) {
    const indentIndicator = needIndentIndicator(string) ? String(indentPerLevel) : "";
    const clip = string[string.length - 1] === "\n";
    const keep = clip && (string[string.length - 2] === "\n" || string === "\n");
    const chomp = keep ? "+" : clip ? "" : "-";
    return indentIndicator + chomp + "\n";
  }
  function dropEndingNewline(string) {
    return string[string.length - 1] === "\n" ? string.slice(0, -1) : string;
  }
  function foldString(string, width) {
    const lineRe = /(\n+)([^\n]*)/g;
    let result = (function() {
      let nextLF = string.indexOf("\n");
      nextLF = nextLF !== -1 ? nextLF : string.length;
      lineRe.lastIndex = nextLF;
      return foldLine(string.slice(0, nextLF), width);
    })();
    let prevMoreIndented = string[0] === "\n" || string[0] === " ";
    let moreIndented;
    let match;
    while (match = lineRe.exec(string)) {
      const prefix = match[1];
      const line = match[2];
      moreIndented = line[0] === " ";
      result += prefix + (!prevMoreIndented && !moreIndented && line !== "" ? "\n" : "") + foldLine(line, width);
      prevMoreIndented = moreIndented;
    }
    return result;
  }
  function foldLine(line, width) {
    if (line === "" || line[0] === " ") return line;
    const breakRe = / [^ ]/g;
    let match;
    let start = 0;
    let end2;
    let curr = 0;
    let next = 0;
    let result = "";
    while (match = breakRe.exec(line)) {
      next = match.index;
      if (next - start > width) {
        end2 = curr > start ? curr : next;
        result += "\n" + line.slice(start, end2);
        start = end2 + 1;
      }
      curr = next;
    }
    result += "\n";
    if (line.length - start > width && curr > start) {
      result += line.slice(start, curr) + "\n" + line.slice(curr + 1);
    } else {
      result += line.slice(start);
    }
    return result.slice(1);
  }
  function escapeString(string) {
    let result = "";
    let char = 0;
    for (let i = 0; i < string.length; char >= 65536 ? i += 2 : i++) {
      char = codePointAt(string, i);
      const escapeSeq = ESCAPE_SEQUENCES[char];
      if (!escapeSeq && isPrintable(char)) {
        result += string[i];
        if (char >= 65536) result += string[i + 1];
      } else {
        result += escapeSeq || encodeHex(char);
      }
    }
    return result;
  }
  function writeFlowSequence(state, level, object2) {
    let _result = "";
    const _tag = state.tag;
    for (let index = 0, length = object2.length; index < length; index += 1) {
      let value = object2[index];
      if (state.replacer) {
        value = state.replacer.call(object2, String(index), value);
      }
      if (writeNode(state, level, value, false, false) || typeof value === "undefined" && writeNode(state, level, null, false, false)) {
        if (_result !== "") _result += "," + (!state.condenseFlow ? " " : "");
        _result += state.dump;
      }
    }
    state.tag = _tag;
    state.dump = "[" + _result + "]";
  }
  function writeBlockSequence(state, level, object2, compact) {
    let _result = "";
    const _tag = state.tag;
    for (let index = 0, length = object2.length; index < length; index += 1) {
      let value = object2[index];
      if (state.replacer) {
        value = state.replacer.call(object2, String(index), value);
      }
      if (writeNode(state, level + 1, value, true, true, false, true) || typeof value === "undefined" && writeNode(state, level + 1, null, true, true, false, true)) {
        if (!compact || _result !== "") {
          _result += generateNextLine(state, level);
        }
        if (state.dump && CHAR_LINE_FEED === state.dump.charCodeAt(0)) {
          _result += "-";
        } else {
          _result += "- ";
        }
        _result += state.dump;
      }
    }
    state.tag = _tag;
    state.dump = _result || "[]";
  }
  function writeFlowMapping(state, level, object2) {
    let _result = "";
    const _tag = state.tag;
    const objectKeyList = Object.keys(object2);
    for (let index = 0, length = objectKeyList.length; index < length; index += 1) {
      let pairBuffer = "";
      if (_result !== "") pairBuffer += ", ";
      if (state.condenseFlow) pairBuffer += '"';
      const objectKey = objectKeyList[index];
      let objectValue = object2[objectKey];
      if (state.replacer) {
        objectValue = state.replacer.call(object2, objectKey, objectValue);
      }
      if (!writeNode(state, level, objectKey, false, false)) {
        continue;
      }
      if (state.dump.length > 1024) pairBuffer += "? ";
      pairBuffer += state.dump + (state.condenseFlow ? '"' : "") + ":" + (state.condenseFlow ? "" : " ");
      if (!writeNode(state, level, objectValue, false, false)) {
        continue;
      }
      pairBuffer += state.dump;
      _result += pairBuffer;
    }
    state.tag = _tag;
    state.dump = "{" + _result + "}";
  }
  function writeBlockMapping(state, level, object2, compact) {
    let _result = "";
    const _tag = state.tag;
    const objectKeyList = Object.keys(object2);
    if (state.sortKeys === true) {
      objectKeyList.sort();
    } else if (typeof state.sortKeys === "function") {
      objectKeyList.sort(state.sortKeys);
    } else if (state.sortKeys) {
      throw new YAMLException2("sortKeys must be a boolean or a function");
    }
    for (let index = 0, length = objectKeyList.length; index < length; index += 1) {
      let pairBuffer = "";
      if (!compact || _result !== "") {
        pairBuffer += generateNextLine(state, level);
      }
      const objectKey = objectKeyList[index];
      let objectValue = object2[objectKey];
      if (state.replacer) {
        objectValue = state.replacer.call(object2, objectKey, objectValue);
      }
      if (!writeNode(state, level + 1, objectKey, true, true, true)) {
        continue;
      }
      const explicitPair = state.tag !== null && state.tag !== "?" || state.dump && state.dump.length > 1024;
      if (explicitPair) {
        if (state.dump && CHAR_LINE_FEED === state.dump.charCodeAt(0)) {
          pairBuffer += "?";
        } else {
          pairBuffer += "? ";
        }
      }
      pairBuffer += state.dump;
      if (explicitPair) {
        pairBuffer += generateNextLine(state, level);
      }
      if (!writeNode(state, level + 1, objectValue, true, explicitPair)) {
        continue;
      }
      if (state.dump && CHAR_LINE_FEED === state.dump.charCodeAt(0)) {
        pairBuffer += ":";
      } else {
        pairBuffer += ": ";
      }
      pairBuffer += state.dump;
      _result += pairBuffer;
    }
    state.tag = _tag;
    state.dump = _result || "{}";
  }
  function detectType(state, object2, explicit) {
    const typeList = explicit ? state.explicitTypes : state.implicitTypes;
    for (let index = 0, length = typeList.length; index < length; index += 1) {
      const type2 = typeList[index];
      if ((type2.instanceOf || type2.predicate) && (!type2.instanceOf || typeof object2 === "object" && object2 instanceof type2.instanceOf) && (!type2.predicate || type2.predicate(object2))) {
        if (explicit) {
          if (type2.multi && type2.representName) {
            state.tag = type2.representName(object2);
          } else {
            state.tag = type2.tag;
          }
        } else {
          state.tag = "?";
        }
        if (type2.represent) {
          const style = state.styleMap[type2.tag] || type2.defaultStyle;
          let _result;
          if (_toString.call(type2.represent) === "[object Function]") {
            _result = type2.represent(object2, style);
          } else if (_hasOwnProperty.call(type2.represent, style)) {
            _result = type2.represent[style](object2, style);
          } else {
            throw new YAMLException2("!<" + type2.tag + '> tag resolver accepts not "' + style + '" style');
          }
          state.dump = _result;
        }
        return true;
      }
    }
    return false;
  }
  function writeNode(state, level, object2, block, compact, iskey, isblockseq) {
    state.tag = null;
    state.dump = object2;
    if (!detectType(state, object2, false)) {
      detectType(state, object2, true);
    }
    const type2 = _toString.call(state.dump);
    const inblock = block;
    if (block) {
      block = state.flowLevel < 0 || state.flowLevel > level;
    }
    const objectOrArray = type2 === "[object Object]" || type2 === "[object Array]";
    let duplicateIndex;
    let duplicate;
    if (objectOrArray) {
      duplicateIndex = state.duplicates.indexOf(object2);
      duplicate = duplicateIndex !== -1;
    }
    if (state.tag !== null && state.tag !== "?" || duplicate || state.indent !== 2 && level > 0) {
      compact = false;
    }
    if (duplicate && state.usedDuplicates[duplicateIndex]) {
      state.dump = "*ref_" + duplicateIndex;
    } else {
      if (objectOrArray && duplicate && !state.usedDuplicates[duplicateIndex]) {
        state.usedDuplicates[duplicateIndex] = true;
      }
      if (type2 === "[object Object]") {
        if (block && Object.keys(state.dump).length !== 0) {
          writeBlockMapping(state, level, state.dump, compact);
          if (duplicate) {
            state.dump = "&ref_" + duplicateIndex + state.dump;
          }
        } else {
          writeFlowMapping(state, level, state.dump);
          if (duplicate) {
            state.dump = "&ref_" + duplicateIndex + " " + state.dump;
          }
        }
      } else if (type2 === "[object Array]") {
        if (block && state.dump.length !== 0) {
          if (state.noArrayIndent && !isblockseq && level > 0) {
            writeBlockSequence(state, level - 1, state.dump, compact);
          } else {
            writeBlockSequence(state, level, state.dump, compact);
          }
          if (duplicate) {
            state.dump = "&ref_" + duplicateIndex + state.dump;
          }
        } else {
          writeFlowSequence(state, level, state.dump);
          if (duplicate) {
            state.dump = "&ref_" + duplicateIndex + " " + state.dump;
          }
        }
      } else if (type2 === "[object String]") {
        if (state.tag !== "?") {
          writeScalar(state, state.dump, level, iskey, inblock);
        }
      } else if (type2 === "[object Undefined]") {
        return false;
      } else {
        if (state.skipInvalid) return false;
        throw new YAMLException2("unacceptable kind of an object to dump " + type2);
      }
      if (state.tag !== null && state.tag !== "?") {
        let tagStr = encodeURI(
          state.tag[0] === "!" ? state.tag.slice(1) : state.tag
        ).replace(/!/g, "%21");
        if (state.tag[0] === "!") {
          tagStr = "!" + tagStr;
        } else if (tagStr.slice(0, 18) === "tag:yaml.org,2002:") {
          tagStr = "!!" + tagStr.slice(18);
        } else {
          tagStr = "!<" + tagStr + ">";
        }
        state.dump = tagStr + " " + state.dump;
      }
    }
    return true;
  }
  function getDuplicateReferences(object2, state) {
    const objects = [];
    const duplicatesIndexes = [];
    inspectNode(object2, objects, duplicatesIndexes);
    const length = duplicatesIndexes.length;
    for (let index = 0; index < length; index += 1) {
      state.duplicates.push(objects[duplicatesIndexes[index]]);
    }
    state.usedDuplicates = new Array(length);
  }
  function inspectNode(object2, objects, duplicatesIndexes) {
    if (object2 !== null && typeof object2 === "object") {
      const index = objects.indexOf(object2);
      if (index !== -1) {
        if (duplicatesIndexes.indexOf(index) === -1) {
          duplicatesIndexes.push(index);
        }
      } else {
        objects.push(object2);
        if (Array.isArray(object2)) {
          for (let i = 0, length = object2.length; i < length; i += 1) {
            inspectNode(object2[i], objects, duplicatesIndexes);
          }
        } else {
          const objectKeyList = Object.keys(object2);
          for (let i = 0, length = objectKeyList.length; i < length; i += 1) {
            inspectNode(object2[objectKeyList[i]], objects, duplicatesIndexes);
          }
        }
      }
    }
  }
  function dump2(input, options) {
    options = options || {};
    const state = new State(options);
    if (!state.noRefs) getDuplicateReferences(input, state);
    let value = input;
    if (state.replacer) {
      value = state.replacer.call({ "": value }, "", value);
    }
    if (writeNode(state, 0, value, true, true)) return state.dump + "\n";
    return "";
  }
  dumper.dump = dump2;
  return dumper;
}
var hasRequiredJsYaml;
function requireJsYaml() {
  if (hasRequiredJsYaml) return jsYaml;
  hasRequiredJsYaml = 1;
  const loader2 = requireLoader();
  const dumper2 = requireDumper();
  function renamed(from, to) {
    return function() {
      throw new Error("Function yaml." + from + " is removed in js-yaml 4. Use yaml." + to + " instead, which is now safe by default.");
    };
  }
  jsYaml.Type = requireType();
  jsYaml.Schema = requireSchema();
  jsYaml.FAILSAFE_SCHEMA = requireFailsafe();
  jsYaml.JSON_SCHEMA = requireJson();
  jsYaml.CORE_SCHEMA = requireCore();
  jsYaml.DEFAULT_SCHEMA = require_default();
  jsYaml.load = loader2.load;
  jsYaml.loadAll = loader2.loadAll;
  jsYaml.dump = dumper2.dump;
  jsYaml.YAMLException = requireException();
  jsYaml.types = {
    binary: requireBinary(),
    float: requireFloat(),
    map: requireMap(),
    null: require_null(),
    pairs: requirePairs(),
    set: requireSet(),
    timestamp: requireTimestamp(),
    bool: requireBool(),
    int: requireInt(),
    merge: requireMerge(),
    omap: requireOmap(),
    seq: requireSeq(),
    str: requireStr()
  };
  jsYaml.safeLoad = renamed("safeLoad", "load");
  jsYaml.safeLoadAll = renamed("safeLoadAll", "loadAll");
  jsYaml.safeDump = renamed("safeDump", "dump");
  return jsYaml;
}
var jsYamlExports = requireJsYaml();
var yaml = /* @__PURE__ */ getDefaultExportFromCjs(jsYamlExports);
var {
  Type,
  Schema,
  FAILSAFE_SCHEMA,
  JSON_SCHEMA,
  CORE_SCHEMA,
  DEFAULT_SCHEMA,
  load,
  loadAll,
  dump,
  YAMLException,
  types,
  safeLoad,
  safeLoadAll,
  safeDump
} = yaml;

// packages/channel-core/src/identity/certificate.ts
import { readFile as readFile2 } from "node:fs/promises";
async function loadTeamCertificate(path) {
  const content = await readFile2(path, "utf-8");
  return JSON.parse(content);
}
function encodeTeamCertificateHeader(cert) {
  return Buffer.from(JSON.stringify(cert), "utf-8").toString("base64");
}

// packages/channel-core/src/identity/keys.ts
import { readFile as readFile3 } from "node:fs/promises";
async function loadSigningKey(path) {
  const content = await readFile3(path, "utf-8");
  const match = content.match(
    /-----BEGIN ED25519 PRIVATE KEY-----\r?\n([\s\S]+?)\r?\n-----END ED25519 PRIVATE KEY-----/
  );
  if (!match) {
    throw new Error(`no ED25519 PRIVATE KEY PEM block in ${path}`);
  }
  const b64 = match[1].replace(/\s/g, "");
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  if (bytes.length !== 32) {
    throw new Error(`invalid seed size ${bytes.length} in ${path}`);
  }
  return bytes;
}

// packages/channel-core/src/config.ts
function selectIdentityHome(workdir, options = {}) {
  const explicitHome = (options.identityHome || "").trim();
  if (explicitHome) {
    if (!isAbsolute(explicitHome)) {
      throw new Error("identityHome option must be an absolute path");
    }
    const root2 = normalize(explicitHome);
    preflightDirectory(root2, "identity home");
    return { root: root2, external: true };
  }
  const configuredHome = (process.env.AWEB_IDENTITY_HOME || "").trim();
  if (!configuredHome) return { root: join(workdir, ".aw"), external: false };
  if (!isAbsolute(configuredHome)) {
    throw new Error("AWEB_IDENTITY_HOME must be an absolute path");
  }
  const root = normalize(configuredHome);
  preflightDirectory(root, "identity home");
  return { root, external: true };
}
async function resolveConfig(workdir, options = {}) {
  const identityHome = selectIdentityHome(workdir, options);
  const grantPath = join(identityHome.root, "grant.yaml");
  if (lstatIfExists(grantPath)?.isFile()) {
    return resolveGrantConfig(identityHome, options);
  }
  const workspacePath = join(identityHome.root, "workspace.yaml");
  const teamsPath = join(identityHome.root, "teams.yaml");
  const identityPath = join(identityHome.root, "identity.yaml");
  const signingKeyPath = join(identityHome.root, "signing.key");
  if (identityHome.external) preflightFile(workspacePath, "workspace config");
  const workspace = await readYAML(workspacePath);
  if (!workspace) {
    throw new Error("current directory is not initialized for aw; run `aw init` first");
  }
  const baseURL = (workspace.aweb_url || "").trim();
  const legacyTeamAddress = (workspace.team_address || "").trim();
  if (legacyTeamAddress && !Array.isArray(workspace.memberships)) {
    throw new Error(
      "This workspace is on the legacy single-team shape (.aw/workspace.yaml has team_address but no memberships). Run aw workspace migrate-multi-team to convert, then retry."
    );
  }
  if (identityHome.external) preflightFile(teamsPath, "team state");
  const teamState = await readYAML(teamsPath);
  if (!teamState) {
    throw new Error("worktree team state is missing .aw/teams.yaml; run `aw init` or `aw team join <token>` first");
  }
  const activeTeam = (options.teamID || teamState.active_team || "").trim();
  const teamMembership = (teamState.memberships || []).find((item) => (item.team_id || "").trim() === activeTeam);
  const workspaceMembership = (workspace.memberships || []).find((item) => (item.team_id || "").trim() === activeTeam);
  const teamID = activeTeam;
  const alias = (teamMembership?.alias || "").trim();
  const certPath = (teamMembership?.cert_path || "").trim();
  if (!baseURL || !teamID || !teamMembership || !workspaceMembership || !alias || !certPath) {
    throw new Error("worktree workspace binding is missing aweb_url, active_team, or the active membership alias");
  }
  if (identityHome.external) preflightFile(signingKeyPath, "signing key");
  const signingKey = await loadSigningKey(signingKeyPath);
  const certificate = await loadConfiguredTeamCertificate(identityHome, teamID, certPath);
  if (identityHome.external) preflightFile(identityPath, "identity config");
  const identity = await readYAML(identityPath);
  const did = computeDIDKey(publicKeyFromSeed(signingKey));
  const identityStableID = (identity?.stable_id || "").trim();
  const certificateStableID = (certificate.member_did_aw || "").trim();
  const stableID = certificateStableID || identityStableID;
  const address = (certificate.member_address || "").trim() || (identity?.address || "").trim();
  const registryURL = (identity?.registry_url || "").trim();
  if ((identity?.did || "").trim() && did !== identity?.did?.trim()) {
    throw new Error("identity.yaml did does not match .aw/signing.key");
  }
  if ((certificate.member_did_key || "").trim() !== did) {
    throw new Error("team certificate member_did_key does not match .aw/signing.key");
  }
  if ((certificate.team_id || "").trim() !== teamID) {
    throw new Error(`team certificate does not match active team ${teamID}`);
  }
  if ((certificate.alias || "").trim() !== alias) {
    throw new Error("active membership alias does not match the team certificate");
  }
  return {
    baseURL,
    identityHome: identityHome.root,
    did,
    stableID,
    address,
    alias,
    teamID,
    registryURL,
    storedBaseURL: workspace.aweb_url || "",
    storedIdentityRegistryURL: identity?.registry_url || "",
    teamServiceURL: teamMembership.aweb_url || "",
    teamRegistryURL: teamMembership.registry_url || "",
    signingKey,
    teamCertificateHeader: encodeTeamCertificateHeader(certificate)
  };
}
async function resolveGrantConfig(identityHome, options) {
  const grantPath = join(identityHome.root, "grant.yaml");
  preflightFile(grantPath, "grant file");
  const grant = await readYAML(grantPath);
  if (!grant) throw new Error(`invalid grant home ${grantPath}: missing grant.yaml`);
  if (grant.version !== 1) throw new Error(`invalid grant home ${grantPath}: unsupported version ${grant.version}`);
  const grantID = (grant.grant_id || "").trim();
  const teamID = (grant.team_id || "").trim();
  const requestedTeam = (options.teamID || "").trim();
  if (requestedTeam && requestedTeam !== teamID) {
    throw new Error(`grant home is bound to team ${teamID}; requested team ${requestedTeam} conflicts`);
  }
  const expiresAt = String(grant.expires_at || "").trim();
  if (expiresAt && Date.now() > Date.parse(expiresAt)) {
    throw new Error(`identity grant ${grantID} expired at ${expiresAt}`);
  }
  const signingKeyPath = join(identityHome.root, "grant-signing.key");
  preflightFile(signingKeyPath, "grant signing key");
  const signingKey = await loadSigningKey(signingKeyPath);
  const grantSessionDID = computeDIDKey(publicKeyFromSeed(signingKey));
  const subject = grant.subject || {};
  return {
    baseURL: (grant.aweb_url || "").trim(),
    identityHome: identityHome.root,
    did: (subject.did_key || "").trim(),
    stableID: (subject.did_aw || "").trim(),
    address: (subject.address || "").trim(),
    alias: (subject.alias || "").trim(),
    teamID,
    registryURL: "",
    // The grant names its one service; it records no registry.
    storedBaseURL: grant.aweb_url || "",
    storedIdentityRegistryURL: "",
    teamServiceURL: grant.aweb_url || "",
    teamRegistryURL: "",
    signingKey,
    teamCertificateHeader: "",
    authMode: "grant",
    grantID,
    grantSessionDID,
    grantScopes: (grant.scopes || []).map((scope) => String(scope).trim()).filter(Boolean)
  };
}
async function loadConfiguredTeamCertificate(identityHome, activeTeam, certPath) {
  const path = identityHome.external ? resolveExternalCertificatePath(identityHome.root, certPath) : join(identityHome.root, certPath);
  try {
    return await loadTeamCertificate(path);
  } catch (error) {
    if (error.code !== "ENOENT") {
      throw error;
    }
    return loadActiveTeamCertificate(identityHome, activeTeam);
  }
}
async function loadActiveTeamCertificate(identityHome, activeTeam) {
  const certsDir = join(identityHome.root, "team-certs");
  if (identityHome.external) preflightDirectory(certsDir, "team certificate directory");
  let files;
  try {
    files = await readdir(certsDir);
  } catch (error) {
    if (error.code === "ENOENT") {
      throw new Error(
        `No .aw/team-certs directory found at ${certsDir}. Run aw workspace migrate-multi-team to convert a legacy workspace, or aw init to create a new one.`
      );
    }
    throw new Error(`Failed to read team certificates from ${certsDir}: ${String(error)}`);
  }
  for (const file of files) {
    if (!file.endsWith(".pem")) continue;
    const path = join(certsDir, file);
    if (identityHome.external) preflightFile(path, "team certificate");
    const cert = await loadTeamCertificate(path);
    if ((cert.team_id || "").trim() === activeTeam) {
      return cert;
    }
  }
  throw new Error(`No team certificate found for active team ${activeTeam} in ${certsDir}`);
}
function resolveExternalCertificatePath(identityHome, storedPath) {
  let certificatePath = storedPath.trim();
  if (certificatePath.startsWith(".aw/")) certificatePath = certificatePath.slice(4);
  if (!certificatePath || isAbsolute(certificatePath) || certificatePath.includes("\\")) {
    throw new Error(`certificate path must be relative to AWEB_IDENTITY_HOME: ${JSON.stringify(storedPath)}`);
  }
  const path = resolve(identityHome, certificatePath);
  const rel = relative(identityHome, path);
  if (rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel)) {
    throw new Error(`certificate path escapes AWEB_IDENTITY_HOME: ${JSON.stringify(storedPath)}`);
  }
  preflightFile(path, "team certificate");
  return path;
}
function preflightDirectory(path, label) {
  const root = parse(path).root;
  const parts = relative(root, path).split(sep).filter(Boolean);
  let current = root;
  for (let index = 0; index < parts.length; index += 1) {
    current = join(current, parts[index]);
    const stat = lstatIfExists(current);
    if (!stat) return;
    if (stat.isSymbolicLink()) {
      const kind = index === parts.length - 1 ? "" : " parent";
      throw new Error(`${label}${kind} ${current} must not be a symlink`);
    }
    if (!stat.isDirectory()) {
      const kind = index === parts.length - 1 ? "" : " parent";
      throw new Error(`${label}${kind} ${current} must be a directory`);
    }
  }
}
function preflightFile(path, label) {
  preflightDirectory(dirname2(path), label);
  const stat = lstatIfExists(path);
  if (!stat) return;
  if (stat.isSymbolicLink()) throw new Error(`${label} ${path} must not be a symlink`);
  if (!stat.isFile()) throw new Error(`${label} ${path} must be a regular file`);
}
function lstatIfExists(path) {
  try {
    return lstatSync(path);
  } catch (error) {
    if (error.code === "ENOENT") return void 0;
    throw error;
  }
}
async function readYAML(path) {
  let content;
  try {
    content = await readFile4(path, "utf-8");
  } catch (error) {
    if (error.code === "ENOENT") return null;
    throw new Error(`cannot read YAML configuration ${path}`, { cause: error });
  }
  let value;
  try {
    value = yaml.load(content);
  } catch (error) {
    throw new Error(`invalid YAML configuration ${path}`, { cause: error });
  }
  if (value === void 0 || value === null) return {};
  if (typeof value !== "object" || Array.isArray(value)) {
    throw new Error(`YAML configuration must contain a mapping: ${path}`);
  }
  return value;
}

// packages/channel-core/src/identity/strict_json.ts
var StrictJSONError = class extends Error {
  constructor(failure, message) {
    super(message);
    this.failure = failure;
  }
  failure;
};
function parseStrictJSON(text2, maxDepth) {
  const reader = new Reader(text2, maxDepth);
  reader.skipWhitespace();
  const value = reader.value(0);
  reader.skipWhitespace();
  if (reader.position !== text2.length) reader.fail("syntax", "trailing data");
  return value;
}
var Reader = class {
  constructor(text2, maxDepth) {
    this.text = text2;
    this.maxDepth = maxDepth;
  }
  text;
  maxDepth;
  position = 0;
  fail(failure, message) {
    throw new StrictJSONError(failure, `${message} at offset ${this.position}`);
  }
  skipWhitespace() {
    while (this.position < this.text.length && " 	\n\r".includes(this.text[this.position])) this.position += 1;
  }
  value(depth) {
    const ch = this.text[this.position];
    if (ch === "{") return this.object(depth + 1);
    if (ch === "[") return this.array(depth + 1);
    if (ch === '"') return this.string();
    if (ch === "-" || ch >= "0" && ch <= "9") return this.number();
    for (const [literal, result] of [["true", true], ["false", false], ["null", null]]) {
      if (this.text.startsWith(literal, this.position)) {
        this.position += literal.length;
        return result;
      }
    }
    return this.fail("syntax", "unexpected character");
  }
  object(depth) {
    if (depth > this.maxDepth) this.fail("depth", "nesting too deep");
    this.position += 1;
    const result = /* @__PURE__ */ Object.create(null);
    this.skipWhitespace();
    if (this.text[this.position] === "}") {
      this.position += 1;
      return { ...result };
    }
    for (; ; ) {
      this.skipWhitespace();
      if (this.text[this.position] !== '"') this.fail("syntax", "expected object key");
      const key = this.string();
      if (Object.prototype.hasOwnProperty.call(result, key)) this.fail("syntax", `duplicate key ${JSON.stringify(key)}`);
      this.skipWhitespace();
      if (this.text[this.position] !== ":") this.fail("syntax", "expected ':'");
      this.position += 1;
      this.skipWhitespace();
      result[key] = this.value(depth);
      this.skipWhitespace();
      const ch = this.text[this.position];
      this.position += 1;
      if (ch === "}") return { ...result };
      if (ch !== ",") this.fail("syntax", "expected ',' or '}'");
    }
  }
  array(depth) {
    if (depth > this.maxDepth) this.fail("depth", "nesting too deep");
    this.position += 1;
    const result = [];
    this.skipWhitespace();
    if (this.text[this.position] === "]") {
      this.position += 1;
      return result;
    }
    for (; ; ) {
      this.skipWhitespace();
      result.push(this.value(depth));
      this.skipWhitespace();
      const ch = this.text[this.position];
      this.position += 1;
      if (ch === "]") return result;
      if (ch !== ",") this.fail("syntax", "expected ',' or ']'");
    }
  }
  string() {
    this.position += 1;
    let result = "";
    for (; ; ) {
      if (this.position >= this.text.length) this.fail("syntax", "unterminated string");
      const ch = this.text[this.position];
      const code = ch.charCodeAt(0);
      if (ch === '"') {
        this.position += 1;
        return result;
      }
      if (code < 32) this.fail("syntax", "control character in string");
      if (code >= 55296 && code <= 57343) {
        const next = this.text.charCodeAt(this.position + 1);
        if (code > 56319 || !(next >= 56320 && next <= 57343)) this.fail("syntax", "lone surrogate");
        result += this.text.slice(this.position, this.position + 2);
        this.position += 2;
        continue;
      }
      if (ch !== "\\") {
        result += ch;
        this.position += 1;
        continue;
      }
      const escape = this.text[this.position + 1];
      this.position += 2;
      const simple = { '"': '"', "\\": "\\", "/": "/", b: "\b", f: "\f", n: "\n", r: "\r", t: "	" };
      if (escape in simple) {
        result += simple[escape];
        continue;
      }
      if (escape !== "u") this.fail("syntax", "invalid escape");
      const unit = this.hexUnit();
      if (unit >= 56320 && unit <= 57343) this.fail("syntax", "lone surrogate");
      if (unit >= 55296 && unit <= 56319) {
        if (this.text.slice(this.position, this.position + 2) !== "\\u") this.fail("syntax", "lone surrogate");
        this.position += 2;
        const low = this.hexUnit();
        if (!(low >= 56320 && low <= 57343)) this.fail("syntax", "lone surrogate");
        result += String.fromCharCode(unit, low);
        continue;
      }
      result += String.fromCharCode(unit);
    }
  }
  hexUnit() {
    const digits = this.text.slice(this.position, this.position + 4);
    if (!/^[0-9A-Fa-f]{4}$/.test(digits)) this.fail("syntax", "invalid \\u escape");
    this.position += 4;
    return parseInt(digits, 16);
  }
  number() {
    const match = /^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/.exec(this.text.slice(this.position));
    if (!match) return this.fail("syntax", "invalid number");
    this.position += match[0].length;
    if (match[2] !== void 0 || match[3] !== void 0) this.fail("number", "number is not an integer");
    const value = Number(match[0]);
    if (!Number.isSafeInteger(value)) this.fail("number", "integer out of safe range");
    return value;
  }
};

// packages/channel-core/src/identity/id_certificates.ts
var ID_CERTIFICATE_PREFIX = "aweb.id-certificate/1\n";
var ID_CHAIN_MAX_CERTIFICATES = 8;
var ID_CHAIN_MAX_DECODED_BYTES = 6144;
var refuse = (reason) => ({ ok: false, reason });
function idCertificateSigningBytes(certificate) {
  return new TextEncoder().encode(ID_CERTIFICATE_PREFIX + canonicalJSONValue(certificate, "id certificate is not canonical JSON"));
}
function idCertificateId(certificate) {
  return "sha256:" + Buffer.from(sha256(idCertificateSigningBytes(certificate))).toString("hex");
}
function decodeIdChain(bytes) {
  if (bytes.length > ID_CHAIN_MAX_DECODED_BYTES) return refuse("bundle_too_large");
  let text2;
  try {
    text2 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return refuse("invalid_json");
  }
  let value;
  try {
    value = parseStrictJSON(text2, 5);
  } catch (error) {
    if (error instanceof StrictJSONError && error.failure !== "syntax") return refuse("invalid_shape");
    return refuse("invalid_json");
  }
  if (canonicalJSONValue(value, "unreachable: strict JSON is canonicalizable") !== text2) return refuse("noncanonical_json");
  const reason = idChainRefusal(value);
  return reason ? refuse(reason) : { ok: true, value };
}
function idChainRefusal(value) {
  if (!isRecord(value) || !hasExactKeys(value, ["certificates", "type", "v"])) return "invalid_shape";
  if (value.v !== 1 || value.type !== "aweb.id-chain" || !Array.isArray(value.certificates)) return "invalid_shape";
  if (value.certificates.length === 0) return "invalid_shape";
  if (value.certificates.length > ID_CHAIN_MAX_CERTIFICATES) return "depth_exceeded";
  for (const signed of value.certificates) {
    const reason = signedShapeRefusal(signed);
    if (reason) return reason;
  }
  for (const signed of value.certificates) {
    const reason = signatureRefusal(signed);
    if (reason) return reason;
  }
  return void 0;
}
function parseSignedIdCertificate(signed) {
  const reason = signedShapeRefusal(signed) ?? signatureRefusal(signed);
  return reason ? refuse(reason) : { ok: true, value: signed };
}
function signedShapeRefusal(signed) {
  if (!isRecord(signed) || !hasExactKeys(signed, ["certificate", "signature"])) return "invalid_shape";
  if (typeof signed.signature !== "string") return "invalid_shape";
  return certificateShapeRefusal(signed.certificate);
}
function certificateShapeRefusal(certificate) {
  const fields = ["domain", "id", "issued_at", "issuer_key", "kind", "parent", "type", "v"];
  if (!isRecord(certificate) || !hasExactKeys(certificate, fields)) return "invalid_shape";
  const { v, type: type2, id, domain, parent, kind, issuer_key, issued_at } = certificate;
  if (v !== 1 || type2 !== "aweb.id-certificate") return "invalid_shape";
  if (typeof domain !== "string" || typeof kind !== "string") return "invalid_shape";
  if (!isCanonicalDomain(domain)) return "invalid_domain";
  if (kind !== "human" && kind !== "agent") return "invalid_kind";
  if (typeof id !== "string" || !isCanonicalIdentityId(id)) return "invalid_shape";
  if (kind === "human" && !id.startsWith("did:aw:")) return "invalid_shape";
  if (typeof issuer_key !== "string" || !isCanonicalDidKey(issuer_key)) return "invalid_shape";
  if (typeof issued_at !== "string" || !isCanonicalSecondTimestamp(issued_at)) return "invalid_shape";
  if (!isRecord(parent) || !hasExactKeys(parent, ["id", "kind"]) || typeof parent.id !== "string") return "invalid_shape";
  if (parent.kind === "namespace") {
    if (parent.id !== domain) return "domain_mismatch";
  } else if (parent.kind === "identity") {
    if (!isCanonicalIdentityId(parent.id)) return "invalid_shape";
  } else {
    return "invalid_shape";
  }
  return void 0;
}
function signatureRefusal(signed) {
  const signature = decodeBase64URL(signed.signature);
  if (!signature || signature.length !== 64) return "invalid_encoding";
  const publicKey = extractPublicKey(signed.certificate.issuer_key);
  const result = idEd25519Verify(publicKey, idCertificateSigningBytes(signed.certificate), signature);
  return result.accepted ? void 0 : "invalid_signature";
}
function idEd25519Verify(publicKey, message, signature) {
  if (!primeSubgroupPoint(publicKey)) return { accepted: false, reason: "invalid_shape" };
  return verifyBytes({ signature, message, publicKey, profile: 1 /* IdentityCertificate */ }) ? { accepted: true, reason: null } : { accepted: false, reason: "invalid_signature" };
}
function decodeBase64URL(value) {
  try {
    return decodeRawURLBase64(value);
  } catch {
    return void 0;
  }
}
var DOMAIN_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
function isCanonicalDomain(domain) {
  return domain.length > 0 && domain.length <= 253 && domain.split(".").every((label) => DOMAIN_LABEL.test(label));
}
function isCanonicalDidKey(value) {
  try {
    const publicKey = extractPublicKey(value);
    return computeDIDKey(publicKey) === value && primeSubgroupPoint(publicKey) !== void 0;
  } catch {
    return false;
  }
}
function isCanonicalDidAw(value) {
  if (!value.startsWith("did:aw:")) return false;
  try {
    const suffix = value.slice("did:aw:".length);
    const decoded = esm_default2.decode(suffix);
    return decoded.length === 20 && esm_default2.encode(decoded) === suffix;
  } catch {
    return false;
  }
}
function isCanonicalIdentityId(value) {
  return isCanonicalDidAw(value) || isCanonicalDidKey(value);
}
var SECOND_TIMESTAMP = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z$/;
function isCanonicalSecondTimestamp(value) {
  const match = SECOND_TIMESTAMP.exec(value);
  if (!match) return false;
  const [year, month, day, hour, minute, second] = match.slice(1).map(Number);
  const date = /* @__PURE__ */ new Date(0);
  date.setUTCFullYear(year, month - 1, day);
  date.setUTCHours(hour, minute, second, 0);
  return year >= 1 && date.getUTCFullYear() === year && date.getUTCMonth() === month - 1 && date.getUTCDate() === day && date.getUTCHours() === hour && date.getUTCMinutes() === minute && date.getUTCSeconds() === second;
}
function keyResponseIdTree(response) {
  const malformed = { state: "malformed", domain: null };
  if (!isRecord(response)) return malformed;
  if (!Object.prototype.hasOwnProperty.call(response, "id_tree")) return { state: "unknown", domain: null };
  const tree = response.id_tree;
  if (!isRecord(tree) || typeof tree.enrolled !== "boolean") return malformed;
  if (!tree.enrolled) return hasExactKeys(tree, ["enrolled"]) ? { state: "not_enrolled", domain: null } : malformed;
  const domain = tree.domain;
  if (!hasExactKeys(tree, ["domain", "enrolled"]) || typeof domain !== "string" || !isCanonicalDomain(domain)) return malformed;
  return { state: "enrolled", domain };
}
function isRecord(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
function hasExactKeys(value, keys) {
  const actual = Object.keys(value).sort();
  return actual.length === keys.length && actual.every((key, index) => key === keys[index]);
}

// packages/channel-core/src/identity/id_verification.ts
var ID_STATUS_FRESH_SECONDS = 60;
function idStatusCacheMode(ageSeconds) {
  if (ageSeconds === null || !Number.isFinite(ageSeconds) || ageSeconds < 0) return "unavailable";
  return ageSeconds <= ID_STATUS_FRESH_SECONDS ? "fresh" : "unavailable";
}
function idStatusRequest(chain, subject, domain) {
  if (chain === null) {
    if (!subject.id.startsWith("did:aw:")) return { lookup: "none" };
    if (domain === void 0) return { lookup: "unavailable" };
    return { lookup: "status", request: { v: 1, domain, ids: [subject.id] } };
  }
  if (idChainRefusal(chain)) return { lookup: "none" };
  const ids = [];
  for (const { certificate } of chain.certificates) {
    if (certificate.id.startsWith("did:aw:") && !ids.includes(certificate.id)) ids.push(certificate.id);
  }
  return { lookup: "status", request: { v: 1, domain: chain.certificates[0].certificate.domain, ids } };
}
function verifyIdChain(chain, subject, evidence) {
  try {
    return verify(chain, subject, evidence);
  } catch (error) {
    if (error instanceof Refusal) return refusal(error.reason);
    throw error;
  }
}
var Refusal = class extends Error {
  constructor(reason) {
    super(reason);
    this.reason = reason;
  }
  reason;
};
function refusal(reason) {
  const unavailable = reason === "status_expired" || reason === "evidence_unavailable";
  const validityUnknown = unavailable || reason === "legacy_no_chain" || reason === "unregistered_identity";
  return {
    outcome: unavailable ? "unavailable" : "unknown",
    human_id: null,
    identity_valid: validityUnknown ? null : false,
    kind: null,
    reason
  };
}
function verify(presented, subject, evidence) {
  let chain = presented;
  if (chain === null) {
    if (!subject.id.startsWith("did:aw:")) return refusal("legacy_no_chain");
    const snapshot2 = trustedSnapshot(evidence, evidence?.namespace_authority.domain);
    if (snapshot2.missing.has(subject.id)) return refusal("unregistered_identity");
    chain = currentChain(snapshot2, subject.id);
  }
  const bundleRefusal = idChainRefusal(chain);
  if (bundleRefusal) throw new Refusal(bundleRefusal);
  const certificates = chain.certificates.map((signed) => signed.certificate);
  const leaf = certificates[certificates.length - 1];
  checkSubjectIds(subject, leaf);
  checkStructure(certificates);
  const domain = certificates[0].domain;
  if (certificates.some((certificate) => certificate.domain !== domain)) throw new Refusal("domain_mismatch");
  checkIssuerKinds(certificates);
  for (let i = 1; i < certificates.length; i += 1) {
    if (isRegistered(certificates[i]) && !isRegistered(certificates[i - 1])) throw new Refusal("unregistered_parent");
  }
  const snapshot = trustedSnapshot(evidence, domain);
  for (const certificate of certificates) {
    if (!isRegistered(certificate)) continue;
    if (snapshot.missing.has(certificate.id)) throw new Refusal("unregistered_identity");
    if (!snapshot.identities.has(certificate.id)) throw new Refusal("evidence_unavailable");
  }
  if (isRegistered(leaf) && subject.did_key !== snapshot.identities.get(leaf.id).currentKey) {
    throw new Refusal("subject_mismatch");
  }
  for (const signed of chain.certificates) {
    const { certificate } = signed;
    if (isRegistered(certificate) && idCertificateId(certificate) !== snapshot.identities.get(certificate.id).head.id) {
      throw new Refusal("superseded_certificate");
    }
  }
  for (let i = 0; i < certificates.length; i += 1) checkIssuerKey(snapshot, certificates, i);
  const invalid = invalidity(snapshot, certificates, certificates.length - 1);
  if (invalid) throw new Refusal(invalid);
  const human = [...certificates].reverse().find((certificate) => certificate.kind === "human");
  return {
    outcome: human ? "nearest_human" : "no_human",
    human_id: human ? human.id : null,
    identity_valid: true,
    kind: leaf.kind,
    reason: "verified"
  };
}
function isRegistered(certificate) {
  return certificate.id.startsWith("did:aw:");
}
function checkSubjectIds(subject, leaf) {
  if (subject.id !== leaf.id) throw new Refusal("subject_mismatch");
  if (subject.team_member_did_aw !== null && subject.team_member_did_aw !== leaf.id) throw new Refusal("subject_mismatch");
  if (subject.team_member_did_key !== null && subject.team_member_did_key !== subject.did_key) {
    throw new Refusal("subject_mismatch");
  }
  if (!isRegistered(leaf) && subject.did_key !== leaf.id) throw new Refusal("subject_mismatch");
}
function checkStructure(certificates) {
  const ids = certificates.map((certificate) => certificate.id);
  if (new Set(ids).size !== ids.length) throw new Refusal("duplicate_id");
  certificates.forEach((certificate, i) => {
    const { parent } = certificate;
    const linked = i === 0 ? parent.kind === "namespace" : parent.kind === "identity" && parent.id === ids[i - 1];
    if (linked) return;
    throw new Refusal(parent.kind === "identity" && ids.indexOf(parent.id) >= i ? "cycle" : "missing_parent");
  });
}
function checkIssuerKinds(certificates) {
  for (let i = 1; i < certificates.length; i += 1) {
    if (certificates[i].kind === "human" && certificates[i - 1].kind === "agent") throw new Refusal("human_issuer_is_agent");
  }
}
var MICROSECOND_TIMESTAMP = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z$/;
function trustedSnapshot(evidence, domain) {
  if (evidence === null || domain === void 0) throw new Refusal("evidence_unavailable");
  if (idStatusCacheMode(evidence.age_seconds) === "unavailable") {
    const age = evidence.age_seconds;
    throw new Refusal(age !== null && Number.isFinite(age) && age > ID_STATUS_FRESH_SECONDS ? "status_expired" : "evidence_unavailable");
  }
  const authority = evidence.namespace_authority;
  if (!isRecord(authority) || !hasExactKeys(authority, ["controller_key", "dns_name", "domain", "inherited"]) || authority.domain !== domain || typeof authority.inherited !== "boolean" || !isCanonicalDidKey(authority.controller_key)) {
    throw new Refusal("evidence_unavailable");
  }
  const snapshot = parseSnapshot(evidence.status, domain);
  if (!snapshot) throw new Refusal("evidence_unavailable");
  const current = snapshot.epochs[snapshot.epochs.length - 1].didKey;
  if (authority.inherited) {
    const delegation = snapshot.delegation;
    const parent = delegation?.parent_domain;
    if (!delegation || typeof parent !== "string" || !isCanonicalDomain(parent) || !domain.endsWith(`.${parent}`) || authority.dns_name !== `_awid.${parent}` || delegation.parent_controller_key !== authority.controller_key || delegation.controller_key !== current) {
      throw new Refusal("evidence_unavailable");
    }
  } else if (authority.dns_name !== `_awid.${domain}` || current !== authority.controller_key) {
    throw new Refusal("evidence_unavailable");
  }
  return snapshot;
}
function parseSnapshot(status, domain) {
  if (!isRecord(status) || !hasExactKeys(status, ["domain", "identities", "missing", "namespace", "observed_at", "v"])) return void 0;
  if (status.v !== 1 || status.domain !== domain || !isTimestamp(status.observed_at)) return void 0;
  const epochs = parseEpochs(status.namespace);
  if (!epochs || !Array.isArray(status.identities) || !Array.isArray(status.missing)) return void 0;
  const identities = /* @__PURE__ */ new Map();
  for (const row of status.identities) {
    const parsed = parseIdentity(row, domain);
    if (!parsed || identities.has(parsed.id)) return void 0;
    identities.set(parsed.id, parsed.status);
  }
  const missing = /* @__PURE__ */ new Set();
  for (const id of status.missing) {
    if (typeof id !== "string" || !isCanonicalDidAw(id) || identities.has(id) || missing.has(id)) return void 0;
    missing.add(id);
  }
  const replacedAt = epochs.filter((epoch) => epoch.continuity === "replaced").at(-1).registeredAt;
  const delegation = isRecord(status.namespace) && isRecord(status.namespace.delegation) ? status.namespace.delegation : void 0;
  return { epochs, replacedAt, identities, missing, delegation };
}
function parseEpochs(namespace) {
  if (!isRecord(namespace) || !(hasExactKeys(namespace, ["epochs"]) || hasExactKeys(namespace, ["delegation", "epochs"])) || !Array.isArray(namespace.epochs)) return void 0;
  if ("delegation" in namespace && (!isRecord(namespace.delegation) || !hasExactKeys(namespace.delegation, ["controller_key", "parent_controller_key", "parent_domain"]))) return void 0;
  const epochs = [];
  for (const [index, row] of namespace.epochs.entries()) {
    if (!isRecord(row) || !hasExactKeys(row, ["continuity", "did_key", "registered_at", "retired_at", "seq"])) return void 0;
    const { seq: seq2, did_key, registered_at, retired_at, continuity } = row;
    if (continuity !== "rotated" && continuity !== "replaced") return void 0;
    if (!isPositiveInteger(seq2) || typeof did_key !== "string" || !isCanonicalDidKey(did_key)) return void 0;
    if (!isTimestamp(registered_at) || !(retired_at === null || isTimestamp(retired_at))) return void 0;
    const previous = epochs[index - 1];
    if (previous && (seq2 <= previous.seq || previous.retiredAt === null || previous.retiredAt > registered_at)) return void 0;
    if (retired_at !== null && retired_at <= registered_at) return void 0;
    if (continuity === "rotated" && (!previous || previous.retiredAt !== registered_at)) return void 0;
    epochs.push({ seq: seq2, didKey: did_key, registeredAt: registered_at, retiredAt: retired_at, continuity });
  }
  if (epochs.length === 0 || epochs[epochs.length - 1].retiredAt !== null) return void 0;
  return epochs;
}
var IDENTITY_FIELDS = ["certificates", "current_certificate_id", "current_key_seq", "id", "key_history", "revocation"];
var DID_LOG_FIELDS = [
  "authorized_by",
  "entry_hash",
  "new_did_key",
  "operation",
  "prev_entry_hash",
  "previous_did_key",
  "seq",
  "signature",
  "state_hash",
  "timestamp"
];
function parseIdentity(row, domain) {
  if (!isRecord(row) || !hasExactKeys(row, IDENTITY_FIELDS)) return void 0;
  const { id, current_certificate_id, current_key_seq, key_history, certificates, revocation } = row;
  if (typeof id !== "string" || !isCanonicalDidAw(id) || !isPositiveInteger(current_key_seq)) return void 0;
  if (!Array.isArray(key_history) || key_history.length === 0) return void 0;
  const entries = [];
  for (const item of key_history) {
    if (!isRecord(item) || !hasExactKeys(item, ["entry", "registered_at"]) || !isTimestamp(item.registered_at)) return void 0;
    if (!isRecord(item.entry) || !hasExactKeys(item.entry, DID_LOG_FIELDS)) return void 0;
    entries.push(item.entry);
  }
  if (verifyDidLogEntries(id, entries, 0).error) return void 0;
  const keys = new Map(entries.map((entry) => [entry.seq, entry.new_did_key]));
  if (entries[entries.length - 1].seq !== current_key_seq) return void 0;
  if (!Array.isArray(certificates) || certificates.length === 0) return void 0;
  const revisions = [];
  for (const [index, item] of certificates.entries()) {
    if (!isRecord(item) || !hasExactKeys(item, ["issuer_key_seq", "registered_at", "signed", "superseded_at"])) return void 0;
    const { signed, registered_at, superseded_at, issuer_key_seq } = item;
    if (!isTimestamp(registered_at) || !(superseded_at === null || isTimestamp(superseded_at))) return void 0;
    if (!isPositiveInteger(issuer_key_seq) || !parseSignedIdCertificate(signed).ok) return void 0;
    const certificate = signed.certificate;
    if (certificate.id !== id || certificate.domain !== domain) return void 0;
    if (revisions.length > 0 && certificate.kind !== revisions[0].certificate.kind) return void 0;
    const previous = revisions[index - 1];
    if (previous && (previous.supersededAt === null || previous.supersededAt > registered_at)) return void 0;
    if (superseded_at !== null && superseded_at <= registered_at) return void 0;
    revisions.push({
      id: idCertificateId(certificate),
      signed,
      certificate,
      registeredAt: registered_at,
      supersededAt: superseded_at,
      issuerKeySeq: issuer_key_seq
    });
  }
  const head = revisions[revisions.length - 1];
  if (head.supersededAt !== null || head.id !== current_certificate_id) return void 0;
  let parsedRevocation = null;
  if (revocation !== null) {
    if (!isRecord(revocation) || !hasExactKeys(revocation, ["effective_from", "revoked_at"])) return void 0;
    if (!isTimestamp(revocation.revoked_at) || !isTimestamp(revocation.effective_from)) return void 0;
    if (revocation.effective_from > revocation.revoked_at) return void 0;
    parsedRevocation = { revokedAt: revocation.revoked_at, effectiveFrom: revocation.effective_from };
  }
  return { id, status: { keys, currentKey: keys.get(current_key_seq), head, revisions, revocation: parsedRevocation } };
}
function currentChain(snapshot, id) {
  const certificates = [];
  let next = id;
  while (next !== void 0) {
    const identity = snapshot.identities.get(next);
    if (!identity || certificates.length === ID_CHAIN_MAX_CERTIFICATES) throw new Refusal("evidence_unavailable");
    certificates.unshift(identity.head.signed);
    const { parent } = identity.head.certificate;
    next = parent.kind === "identity" ? parent.id : void 0;
  }
  return { v: 1, type: "aweb.id-chain", certificates };
}
function checkIssuerKey(snapshot, certificates, i) {
  const certificate = certificates[i];
  const parentId = i === 0 ? null : certificates[i - 1].id;
  if (isRegistered(certificate)) {
    const revision = snapshot.identities.get(certificate.id).head;
    if (witnessedIssuerKey(snapshot, parentId, revision) !== certificate.issuer_key) throw new Refusal("evidence_unavailable");
    return;
  }
  if (certificate.issuer_key !== currentKey(snapshot, parentId)) throw new Refusal("stale_issuer_key");
}
function witnessedIssuerKey(snapshot, parentId, revision) {
  if (parentId === null) {
    const epoch = snapshot.epochs.find((epoch2) => epoch2.seq === revision.issuerKeySeq);
    if (!epoch || epoch.registeredAt > revision.registeredAt) return void 0;
    if (epoch.retiredAt !== null && revision.registeredAt >= epoch.retiredAt) return void 0;
    return epoch.didKey;
  }
  return snapshot.identities.get(parentId)?.keys.get(revision.issuerKeySeq);
}
function currentKey(snapshot, parentId) {
  if (parentId === null) return snapshot.epochs[snapshot.epochs.length - 1].didKey;
  if (!parentId.startsWith("did:aw:")) return parentId;
  return snapshot.identities.get(parentId).currentKey;
}
function invalidity(snapshot, certificates, i) {
  const certificate = certificates[i];
  if (isRegistered(certificate)) {
    const identity = snapshot.identities.get(certificate.id);
    if (identity.revocation) return "revoked";
    if (identity.head.registeredAt < snapshot.replacedAt) return "root_replaced";
  }
  if (i === 0) return null;
  if (certificate.kind === "agent") return invalidity(snapshot, certificates, i - 1);
  const registeredAt = snapshot.identities.get(certificate.id).head.registeredAt;
  return invalidityAt(snapshot, certificates[i - 1].id, registeredAt, ID_CHAIN_MAX_CERTIFICATES);
}
function invalidityAt(snapshot, id, at, depth) {
  const identity = snapshot.identities.get(id);
  if (!identity || depth === 0) throw new Refusal("evidence_unavailable");
  const revision = identity.revisions.find((r) => r.registeredAt < at && (r.supersededAt === null || r.supersededAt > at));
  if (!revision) throw new Refusal("evidence_unavailable");
  if (identity.revocation && identity.revocation.effectiveFrom <= at) return "revoked";
  if (revision.registeredAt < snapshot.replacedAt) return "root_replaced";
  const { parent } = revision.certificate;
  const parentId = parent.kind === "identity" ? parent.id : null;
  if (witnessedIssuerKey(snapshot, parentId, revision) !== revision.certificate.issuer_key) {
    throw new Refusal("evidence_unavailable");
  }
  if (parentId === null) return null;
  if (snapshot.identities.get(parentId)?.revisions[0].certificate.kind !== "human") throw new Refusal("human_issuer_is_agent");
  return invalidityAt(snapshot, parentId, revision.registeredAt, depth - 1);
}
function isTimestamp(value) {
  return typeof value === "string" && MICROSECOND_TIMESTAMP.test(value);
}
function isPositiveInteger(value) {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0;
}
function isUnavailableIdEvidence(reason) {
  return reason === "stale_issuer_key" || reason === "status_expired" || reason === "evidence_unavailable";
}
function idRequestDisposition(result, subject, originalAuthPassed) {
  if (!originalAuthPassed) return { ordinary: "refuse", human_required: "refuse" };
  const human_required = result.outcome === "nearest_human" ? "continue" : "refuse";
  const localLeaf = !subject.id.startsWith("did:aw:");
  if (isUnavailableIdEvidence(result.reason)) {
    return { ordinary: localLeaf ? "continue" : "refuse", human_required };
  }
  switch (result.reason) {
    case "verified":
    case "legacy_no_chain":
    case "unregistered_identity":
      return { ordinary: "continue", human_required };
    default:
      return { ordinary: "refuse", human_required };
  }
}

// packages/channel-core/src/identity/id_status.ts
import * as dns from "node:dns/promises";

// packages/channel-core/src/identity/kept_answers.ts
var KEPT_MAX_BYTES = 16 * 1024 * 1024;
var KeptAnswers = class {
  constructor(most = 4e3) {
    this.most = most;
  }
  most;
  slots = /* @__PURE__ */ new Set();
  bytes = 0;
  map(bytesOf = (value) => JSON.stringify(value)?.length ?? 0) {
    return new KeptMap(this, bytesOf);
  }
  add(slot) {
    this.slots.add(slot);
    this.bytes += slot.bytes;
    while (this.slots.size > this.most || this.bytes > KEPT_MAX_BYTES) this.slots.values().next().value.drop();
  }
  remove(slot) {
    if (this.slots.delete(slot)) this.bytes -= slot.bytes;
  }
};
var KeptMap = class extends Map {
  constructor(kept, bytesOf) {
    super();
    this.kept = kept;
    this.bytesOf = bytesOf;
  }
  kept;
  bytesOf;
  slotOf = /* @__PURE__ */ new Map();
  set(key, value) {
    this.delete(key);
    const slot = { bytes: key.length + this.bytesOf(value), drop: () => {
      this.delete(key);
    } };
    super.set(key, value);
    this.slotOf.set(key, slot);
    this.kept.add(slot);
    return this;
  }
  delete(key) {
    const slot = this.slotOf.get(key);
    if (slot) this.kept.remove(slot);
    this.slotOf.delete(key);
    return super.delete(key);
  }
};

// packages/channel-core/src/identity/id_status.ts
var IdStatusClient = class {
  constructor(fetchImpl = fetch, resolveTxt3 = dns.resolveTxt, now = Date.now, options = {}) {
    this.fetchImpl = fetchImpl;
    this.resolveTxt = resolveTxt3;
    this.now = now;
    this.options = options;
  }
  fetchImpl;
  resolveTxt;
  now;
  options;
  kept = new KeptAnswers();
  cache = this.kept.map();
  inflight = /* @__PURE__ */ new Map();
  /** The status request that each subject's last message needed. */
  lastRequest = this.kept.map();
  async authority(domain) {
    const defaultRegistryURL = this.options.defaultRegistryURL === void 0 ? DEFAULT_AWID_REGISTRY_URL : this.options.defaultRegistryURL;
    const authority = await discoverAuthoritativeRegistry(domain, this.resolveTxt, defaultRegistryURL);
    return defaultRegistryURL === null ? selectedRegistryAuthority(authority, this.options.fallbackRegistryURL || "") : authority;
  }
  async evidence(chain, subject, domain) {
    const plan = idStatusRequest(chain, subject, domain);
    if (plan.lookup !== "status") return null;
    const key = canonicalJSONValue(plan.request, "invalid status request");
    this.lastRequest.set(subject.id, { key, request: plan.request });
    const cached = this.cache.get(key);
    if (cached && this.fresh(cached.at)) return { ...cached.evidence, age_seconds: (this.now() - cached.at) / 1e3 };
    const pending = this.inflight.get(key);
    if (pending) return pending;
    return this.beginRefresh(key, plan.request);
  }
  /**
   * At a mail's event, beside the inbox read: when the status that this
   * subject's last message needed is past its 60 s, read it again now. It is the
   * read that evidence() makes for that request, begun sooner; evidence() joins
   * it, or finds its answer, by the same request and the same 60 s. A message
   * that needs another request reads its own.
   */
  refreshIfStale(subjectID) {
    const last = this.lastRequest.get(subjectID);
    if (!last) return;
    const cached = this.cache.get(last.key);
    if (cached && this.fresh(cached.at) || this.inflight.has(last.key)) return;
    void this.beginRefresh(last.key, last.request);
  }
  /** Reads the status for key, as the one read in flight for it. It never rejects. */
  beginRefresh(key, request) {
    const attempt = this.refresh(key, request).finally(() => {
      this.inflight.delete(key);
    });
    this.inflight.set(key, attempt);
    return attempt;
  }
  fresh(at) {
    const age = this.now() - at;
    return age >= 0 && age <= 6e4;
  }
  async refresh(key, request) {
    this.cache.delete(key);
    try {
      const evidence = await this.bounded(async (signal) => {
        const authority = await this.authority(request.domain);
        if (!authority.controllerDid) throw Error("identity namespace authority unavailable");
        const response = await this.fetchImpl(`${authority.registryURL}/v1/id-certificates/status`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(request),
          redirect: "error",
          signal
        });
        if (!response.ok) throw Error("identity status unavailable");
        const status = await readBoundedJSON(response);
        if (!isRecord(status)) throw Error("malformed identity status");
        return { status, namespace_authority: { domain: request.domain, dns_name: authority.dnsName, inherited: authority.inherited, controller_key: authority.controllerDid }, age_seconds: 0 };
      });
      this.cache.set(key, { at: this.now(), evidence });
      return evidence;
    } catch {
      return null;
    }
  }
  async bounded(operation) {
    const controller = new AbortController();
    let timer;
    const timeout = new Promise((_, reject) => {
      timer = setTimeout(() => {
        controller.abort();
        reject(Error("identity status timed out"));
      }, 5e3);
    });
    try {
      return await Promise.race([operation(controller.signal), timeout]);
    } finally {
      clearTimeout(timer);
    }
  }
};

// packages/channel-core/src/identity/registry.ts
import * as dns2 from "node:dns/promises";
import { isIP } from "node:net";
var import_tldts = __toESM(require_cjs(), 1);

// packages/channel-core/src/identity/listening.ts
var TICK_MS = 100;
var Listening = class {
  open = 0;
  timer;
  last = 0;
  lost = 0;
  /** Watch from now until end; heldUp says for how long, of that time, nobody was listening. */
  begin() {
    if (this.open++ === 0) {
      this.last = Date.now();
      this.timer = setInterval(() => this.look(true), TICK_MS);
      this.timer.unref?.();
    }
    this.look();
    const before = this.lost;
    return {
      heldUp: () => {
        this.look();
        return this.lost - before;
      },
      end: () => {
        if (--this.open === 0) clearInterval(this.timer);
      }
    };
  }
  look(tick = false) {
    const now = Date.now(), late = now - this.last - TICK_MS;
    if (late > 0) this.lost += late;
    if (tick || late > 0) this.last = now;
  }
};
var nextTurn = setImmediate;
var Pieces = class {
  waiting = [];
  going = false;
  /** Resolves when the next piece of a work with so much left may be done, at once and without a pause in it. */
  turn(left) {
    return new Promise((go) => {
      this.waiting.push({ left, go });
      if (!this.going) this.next();
    });
  }
  next() {
    this.going = this.waiting.length > 0;
    if (!this.going) return;
    nextTurn(() => {
      let least = 0;
      this.waiting.forEach(({ left }, i) => {
        if (left < this.waiting[least].left) least = i;
      });
      this.waiting.splice(least, 1)[0].go();
      this.next();
    });
  }
};

// packages/channel-core/src/identity/registry_reads.ts
var WINDOW_MS = 3e4;
var OTHERS_TIME_MS = 1e4;
var OTHERS_READ_MS = 5e3;
var OWN_READ_MS = 1e4;
var OTHERS_MAX_BYTES = 64 * 1024;
var OTHERS_LOG_MAX_BYTES = 128 * 1024;
var OWN_MAX_BYTES = 10 * 1024 * 1024;
var HELD_UP_MS = 1e3;
var STRANGERS_AT_ONCE = 4;
var ACCEPTED_AT_ONCE = 64;
var NotAsked = class extends Error {
};
function answered(error) {
  const status = error?.statusCode;
  return typeof status === "number" && !isSilent(status);
}
function isSilent(status) {
  return status >= 500 || status === 429;
}
var RegistryReads = class {
  constructor(fetchImpl, resolveTxtImpl, now, own) {
    this.fetchImpl = fetchImpl;
    this.resolveTxtImpl = resolveTxtImpl;
    this.now = now;
    this.own = own;
  }
  fetchImpl;
  resolveTxtImpl;
  now;
  own;
  /** For all that is remembered of answers, here and by those that ask. */
  kept = new KeptAnswers();
  strangers = { spent: new Spent(), places: new Places(STRANGERS_AT_ONCE) };
  acceptedPlaces = new Places(ACCEPTED_AT_ONCE);
  /** By a registry and an ID whose home it is. */
  homes = this.kept.map();
  /** By registry or DNS name: when it last took all its time and gave nothing. */
  silent = this.kept.map();
  /** By registry and what was asked about: how that question failed. */
  unanswered = this.kept.map(({ error }) => error.message.length);
  /** The same question, asked by several at a time, is asked once. */
  open = /* @__PURE__ */ new Map();
  /** registryURL is the home of stableID, whom the reader has accepted. */
  asHome(registryURL, stableID) {
    const key = `${new URL(registryURL).origin} ${stableID}`;
    this.homes.set(key, this.homes.get(key) ?? new Spent());
  }
  /**
   * What understand makes of the answer at url, all in the time of the question.
   * What it throws means that the registry gave none, but for a refusal
   * (answered); NotAsked, that it was not asked. One that is asked alone serves
   * nobody else.
   */
  async read(url, headers, understand, alone = false) {
    const ask = () => this.askAt(url, { method: "GET", redirect: "error", headers }, understand, () => false);
    if (alone) return ask();
    const key = `${url} ${JSON.stringify(headers)}`;
    let asked = this.open.get(key);
    if (!asked) {
      asked = ask().finally(() => this.open.delete(key));
      this.open.set(key, asked);
    }
    return asked;
  }
  /** As fetch, with the answer read whole. A status is the answer's. */
  fetch = async (input, init) => this.askAt(input instanceof Request ? input.url : String(input), init, async (answer) => answer, ({ status }) => isSilent(status));
  resolveTxt = (name) => this.ask(`dns:${name}`, name, () => this.resolveTxtImpl(name), () => false);
  askAt(address, init, understand, isNone) {
    const url = new URL(address);
    const maxBytes = this.own.has(url.origin) ? OWN_MAX_BYTES : url.pathname.endsWith("/log") ? OTHERS_LOG_MAX_BYTES : OTHERS_MAX_BYTES;
    return this.ask(url.origin, askedAbout(url), async (signal, read) => {
      const response = await this.fetchImpl(address, { ...init, signal: init?.signal ? AbortSignal.any([init.signal, signal]) : signal });
      const text2 = await readBoundedResponse(response, maxBytes);
      read();
      return understand(new Response(
        [101, 204, 205, 304].includes(response.status) ? null : text2,
        { status: response.status, headers: { "Content-Type": response.headers.get("Content-Type") ?? "" } }
      ), signal);
    }, isNone);
  }
  failed(who, about, error, whole = false) {
    if (this.own.has(who) && !whole && !(error instanceof NotAsked)) return;
    this.unanswered.set(`${who} ${about}`, { at: this.now(), error });
    if (whole) this.silent.set(who, this.now());
  }
  async ask(who, about, question, isNone) {
    const own = this.own.has(who), home = this.homes.get(`${who} ${about}`);
    const places = own ? void 0 : home ? this.acceptedPlaces : this.strangers.places;
    await places?.take();
    const started = this.now();
    try {
      const lately = (at) => at !== void 0 && started - at < WINDOW_MS;
      const before = this.unanswered.get(`${who} ${about}`);
      if (before && lately(before.at)) throw before.error;
      if (!home && lately(this.silent.get(who))) throw new NotAsked(`${who} is not asked: it did not answer another question a moment ago`);
      const spent = own ? void 0 : home ?? this.strangers.spent;
      const whole = own ? OWN_READ_MS : OTHERS_READ_MS;
      const limit = Math.min(whole, spent ? OTHERS_TIME_MS - spent.at(started) : whole);
      if (limit <= 0) throw new NotAsked(`${who} is not asked: ${home ? "it" : "the registries of strangers"} took all the time there is for now`);
      spent?.begin(started);
      try {
        return await this.within(who, about, limit, limit < whole, question, isNone);
      } finally {
        spent?.end(this.now());
      }
    } finally {
      places?.leave();
    }
  }
  async within(who, about, limit, cutShort, question, isNone) {
    const controller = new AbortController(), started = this.now(), watch = listening.begin();
    const heldUp = () => watch.heldUp() > HELD_UP_MS || this.now() - started > limit + HELD_UP_MS;
    let late, read = false, again = false, timer;
    const timeout = new Promise((_, reject) => {
      const up = () => {
        if (!cutShort && !again && heldUp()) {
          again = true;
          timer = setTimeout(up, HELD_UP_MS);
          return;
        }
        late = cutShort ? new NotAsked(`${who} had only the time that was left`) : again ? new NotAsked(`the reader was held up while it asked ${who}`) : read ? new NotAsked(`the answer of ${who} takes longer to check than there is time`) : new Error(`${who} did not answer in ${limit / 1e3} s`);
        controller.abort(late);
        reject(late);
      };
      timer = setTimeout(up, limit);
    });
    try {
      const answer = await Promise.race([question(controller.signal, () => {
        read = true;
      }), timeout]);
      if (isNone(answer)) this.failed(who, about, new Error(`${who} did not answer a moment ago`));
      return answer;
    } catch (error) {
      if (isDNSAnswer(error) || answered(error)) throw error;
      if (late instanceof NotAsked) throw late;
      if (!late && !(error instanceof ResponseTooLargeError) && heldUp()) throw new NotAsked(`the reader was held up while it asked ${who}`);
      const failure = error instanceof ResponseTooLargeError ? new NotAsked(`the answer of ${who} is longer than the limit to what is read of it`) : error instanceof Error ? error : new Error(String(error));
      this.failed(who, about, failure, !!late);
      throw failure;
    } finally {
      clearTimeout(timer);
      watch.end();
    }
  }
};
var listening = new Listening();
var Spent = class {
  since = -Infinity;
  ms = 0;
  open = 0;
  from = 0;
  at(now) {
    if (now - this.since >= WINDOW_MS) {
      this.since = this.from = now;
      this.ms = 0;
    }
    return this.ms + (this.open ? Math.max(0, now - this.from) : 0);
  }
  begin(now) {
    if (this.open++ === 0) this.from = now;
  }
  end(now) {
    if (--this.open === 0) this.ms += Math.max(0, now - this.from);
  }
};
var Places = class {
  constructor(most) {
    this.most = most;
  }
  most;
  taken = 0;
  waiting = [];
  async take() {
    if (this.taken < this.most) this.taken += 1;
    else await new Promise((resolve2) => this.waiting.push(resolve2));
  }
  leave() {
    const next = this.waiting.shift();
    if (next) next();
    else this.taken -= 1;
  }
};
function askedAbout({ pathname }) {
  const id = /^\/v1\/did\/([^/]+)\//.exec(pathname)?.[1];
  return id ? decodeURIComponent(id) : pathname;
}
function isDNSAnswer(error) {
  return ["ENOTFOUND", "ENODATA", "ENOENT"].includes(error?.code ?? "");
}

// packages/channel-core/src/identity/registry.ts
var DEFAULT_AWID_REGISTRY_URL = "https://api.awid.ai";
var REGISTRY_DISCOVERY_TTL_MS = 15 * 60 * 1e3;
var REGISTRY_ADDRESS_TTL_MS = 5 * 60 * 1e3;
var REGISTRY_KEY_TTL_MS = 15 * 60 * 1e3;
var FAILED_DOMAINS_MAX = 256;
var RESOLVER_BYTES = 4 * 1024;
var ENROLLMENT_MAX_AGE_MS = 6e4;
var BAD_LOG_MS = 3e4;
var LOG_PIECE = 8;
var DATED_AHEAD_MAX_MS = 5 * 6e4;
var DATED_AHEAD = "the sender's key history has an entry dated ahead of this clock";
var REGISTRY_FORCED_READ_INTERVAL_MS = 30 * 1e3;
var EARLY_KEY_READ_MAX_AGE_MS = 5 * 1e3;
var EarlyReceivedKeyRead = class {
  constructor(teamID, stableID, startedAt, answer) {
    this.teamID = teamID;
    this.stableID = stableID;
    this.startedAt = startedAt;
    this.answer = answer;
  }
  teamID;
  stableID;
  startedAt;
  answer;
  taken = false;
  /**
   * The read, for the first check that asks, when it is that check's own: the
   * same team and sender, begun at most EARLY_KEY_READ_MAX_AGE_MS before.
   */
  take(teamID, stableID, now) {
    if (this.taken) return void 0;
    this.taken = true;
    const age = now - this.startedAt;
    return teamID === this.teamID && stableID === this.stableID && age >= 0 && age <= EARLY_KEY_READ_MAX_AGE_MS ? this.answer : void 0;
  }
};
function registryKey(registryURL, stableID) {
  return `${registryURL.trim().replace(/\/+$/, "")}|${stableID.trim()}`;
}
function pathSafeSegment(value) {
  return encodeURIComponent(value).replace(/%3A/gi, ":");
}
function isValidDidLogSequence(seq2) {
  return Number.isSafeInteger(seq2) && seq2 >= 1;
}
function selectedRegistryAuthority(authority, fallbackRegistryURL) {
  const named2 = authority.registryURL;
  if (named2) {
    if (isFrozenRegistry(named2)) {
      throw new Error(`${authority.dnsName} names the frozen registry ${named2}`);
    }
    return authority;
  }
  if (!fallbackRegistryURL) {
    throw new Error(`${authority.dnsName}: no registry is selected: the record names none, and none was chosen`);
  }
  return { ...authority, registryURL: fallbackRegistryURL };
}
function isFrozenRegistry(origin) {
  return canonicalServerOrigin(origin) === canonicalServerOrigin(DEFAULT_AWID_REGISTRY_URL);
}
var RegistryResolver = class _RegistryResolver {
  constructor(fetchImpl = fetch, resolveTxtImpl = dns2.resolveTxt, now = () => Date.now(), options, reads) {
    this.now = now;
    this.options = options;
    this.defaultRegistryURL = options?.defaultRegistryURL === void 0 ? DEFAULT_AWID_REGISTRY_URL : options.defaultRegistryURL;
    const selected = (value) => {
      const registryURL = value?.trim() ? canonicalServerOrigin(value) : "";
      if (this.defaultRegistryURL === null && registryURL && isFrozenRegistry(registryURL)) {
        throw new Error(`the selected registry ${registryURL} is the frozen registry`);
      }
      return registryURL;
    };
    this.teamRegistryURL = selected(options?.teamRegistryURL);
    this.fallbackRegistryURL = selected(options?.fallbackRegistryURL) || this.teamRegistryURL;
    const own = new Set([this.teamRegistryURL, this.fallbackRegistryURL].filter(Boolean).map((url) => new URL(url).origin));
    this.reads = reads ?? new RegistryReads(fetchImpl, resolveTxtImpl, now, own);
    const { kept } = this.reads;
    this.registryCache = kept.map();
    this.addressCache = kept.map();
    this.keyCache = kept.map();
    this.headCache = kept.map();
    this.receivedRegistries = kept.map(() => RESOLVER_BYTES);
    this.forcedReads = kept.map();
    this.failedDomains = new KeptAnswers(FAILED_DOMAINS_MAX).map();
    this.badLogs = kept.map();
    const accountability = new RegistryReads(fetchImpl, resolveTxtImpl, now, own);
    this.idStatus = new IdStatusClient(accountability.fetch, accountability.resolveTxt, now, {
      defaultRegistryURL: this.defaultRegistryURL,
      fallbackRegistryURL: this.fallbackRegistryURL
    });
    const identityAddress = (options?.identityAddress || "").trim();
    const splitIdentityAddress = identityAddress ? splitRegistryAddress(identityAddress) : null;
    if (identityAddress && !splitIdentityAddress) {
      throw new Error("identity address must be domain/name");
    }
    this.ownDomain = splitIdentityAddress?.domain || canonicalizeDomain(teamNamespace(options?.teamID || ""));
    this.ownRegistryURL = !splitIdentityAddress && this.teamRegistryURL || this.fallbackRegistryURL;
  }
  now;
  options;
  idStatus;
  registryCache;
  addressCache;
  /** By registry and ID: one registry's answer is not another's. */
  keyCache;
  headCache;
  receivedRegistries;
  reads;
  /** The last read a disagreeing cached answer forced, per sender address or key. */
  forcedReads;
  fallbackRegistryURL;
  teamRegistryURL;
  /** Asked at ownRegistryURL with no look-up. */
  ownDomain;
  ownRegistryURL;
  /** The domains whose failed look-up was reported, until one answers. */
  failedDomains;
  /** By ID and the log itself: one that does not verify, which is not checked again at once. */
  badLogs;
  defaultRegistryURL;
  async verifyStableIdentity(address, stableID, expectedCurrentDidKey = "", home, checkpointFor) {
    const split2 = splitRegistryAddress(address);
    if (!split2 || !stableID.trim()) {
      return { outcome: "OK_DEGRADED" };
    }
    let resolvedAddress;
    try {
      resolvedAddress = await this.resolveAddress(split2.domain, split2.name);
    } catch (error) {
      if (home && !answered(error)) return this.verifyAtHome(stableID, expectedCurrentDidKey, home, "unread");
      return { outcome: "OK_DEGRADED", error: String(error), countsForNone: answered(error) };
    }
    if (resolvedAddress.response.did_aw !== stableID) {
      const readKey = `address:${split2.domain}/${split2.name}`;
      const claim2 = this.claimForcedRead(readKey);
      const notReadAgain = (error) => home ? this.verifyAtHome(stableID, expectedCurrentDidKey, home, "anothers") : { outcome: "STALE_CACHE", error, countsForNone: true, claimedAddress: "anothers" };
      if (!claim2.allowed && claim2.lastFailed) return notReadAgain("registry address could not be read again in this interval");
      if (claim2.allowed) {
        try {
          resolvedAddress = await this.resolveAddress(split2.domain, split2.name, true);
          this.recordForcedRead(readKey);
        } catch (error) {
          this.recordForcedRead(readKey, error);
          return notReadAgain(String(error));
        }
      }
      if (resolvedAddress.response.did_aw !== stableID) {
        return { outcome: "HARD_ERROR", error: "registry address did:aw mismatch" };
      }
    }
    const registryURL = home?.registryURL ?? resolvedAddress.registryURL;
    if (home) this.reads.asHome(registryURL, stableID);
    const checkpoint = home?.head ?? checkpointFor?.(registryURL);
    if (checkpoint) this.seedVerifiedHead(registryURL, stableID, checkpoint);
    return { ...await this.verifyStableIdentityAtRegistry(registryURL, stableID, expectedCurrentDidKey), registryURL };
  }
  /** The key of stableID at its home, while the registry of the claimed address cannot say whose that is. */
  async verifyAtHome(stableID, expectedCurrentDidKey, { registryURL, head }, claimedAddress) {
    this.reads.asHome(registryURL, stableID);
    this.seedVerifiedHead(registryURL, stableID, head);
    return { ...await this.verifyStableIdentityAtRegistry(registryURL, stableID, expectedCurrentDidKey), registryURL, claimedAddress };
  }
  /**
   * Whether a cached answer that disagrees with a signed message may be read
   * again from the registry now: once per REGISTRY_FORCED_READ_INTERVAL_MS for
   * that sender. When it may not, lastFailed says whether the read that used
   * the interval failed; the cache then still holds the older answer.
   */
  claimForcedRead(key) {
    const now = this.now();
    const last = this.forcedReads.get(key);
    if (last && now - last.at < REGISTRY_FORCED_READ_INTERVAL_MS) {
      return { allowed: false, lastFailed: last.failed };
    }
    this.forcedReads.set(key, { at: now, failed: false });
    return { allowed: true, lastFailed: false };
  }
  /** How a claimed read ended. One that was not asked used nothing: it is asked when there is time. */
  recordForcedRead(key, error) {
    const read = this.forcedReads.get(key);
    if (error instanceof NotAsked) this.forcedReads.delete(key);
    else if (read) this.forcedReads.set(key, { ...read, failed: error !== void 0 });
  }
  /** An addressless sender's key is read at the registry their presented ID
   * chain selects when that registry's status evidence verifies the chain for
   * this exact sender and key, otherwise at the selected delivery team's
   * (docs/identity-messaging-contract.md, "Received global senders without an
   * address"; aweb-adyx.43.2). Each registry has independent key/log caches;
   * no address is manufactured. An ID that has a home is read there, whatever a
   * chain names. */
  async verifyReceivedIdentity(teamID, stableID, did, home, idChain, early) {
    try {
      const teamRegistryURL = home && !early ? "" : await this.teamRegistry(teamID).catch((error) => {
        if (home) return "";
        throw error;
      });
      const registryURL = home?.registryURL ?? await this.senderChainRegistry(teamRegistryURL, idChain, stableID, did);
      if (registryURL === null) throw new Error("the domain of the sender's ID chain could not be looked up, or the registry it names does not verify the chain");
      let scoped = this.receivedRegistries.get(registryURL);
      if (!scoped) {
        scoped = new _RegistryResolver(void 0, void 0, this.now, { defaultRegistryURL: this.defaultRegistryURL }, this.reads);
        this.receivedRegistries.set(registryURL, scoped);
      }
      if (home) {
        this.reads.asHome(registryURL, stableID);
        scoped.seedVerifiedHead(registryURL, stableID, home.head);
      }
      const taken = early?.take(teamID, stableID, this.now());
      const answer = registryURL === teamRegistryURL ? taken : void 0;
      return { ...await scoped.verifyStableIdentityAtRegistry(registryURL, stableID, did, true, answer), registryURL };
    } catch (error) {
      return { outcome: "OK_DEGRADED", error: String(error) };
    }
  }
  /**
   * Begin, at a mail's event, the fresh key read that verifyReceivedIdentity
   * makes for that mail's sender, so that it runs beside the inbox read and not
   * after it. The same request to the same registry, with no cache; it writes
   * nothing here. The event that names the sender is not authority: the check
   * still runs on the message, and takes this read only for that sender.
   */
  startReceivedKeyRead(teamID, stableID) {
    if (!stableID.startsWith("did:aw:")) return void 0;
    const startedAt = this.now();
    const answer = (async () => {
      const registryURL = await this.teamRegistry(teamID);
      const response = await this.readDidKey(registryURL, stableID, true, true);
      return { registryURL, response, readAt: this.now() };
    })();
    answer.catch(() => {
    });
    return new EarlyReceivedKeyRead(teamID, stableID, startedAt, answer);
  }
  /** The registry of a delivery team: the one the home pins for its own team, else by the team's domain. */
  async teamRegistry(teamID) {
    const domain = teamNamespace(teamID);
    if (!domain) throw new Error("invalid delivery team");
    if (this.teamRegistryURL && teamID === this.options?.teamID) return this.teamRegistryURL;
    return (await this.discoverRegistry(domain)).replace(/\/+$/, "");
  }
  /** The registry a presented ID chain selects for an addressless sender, the
   * team's registry when it selects none, or null when the selection decides
   * nothing. The chain's domain is a lookup hint: its own _awid record, read
   * independently of the team's pin, names the registry, and a registry other
   * than the team's is used only when its status evidence verifies the chain
   * for this sender and key, as the server's selected_id_registry requires.
   * The team's registry is never asked in place of a selection that fails, nor
   * of a domain that cannot be looked up: the first registry stays the ID's home. */
  async senderChainRegistry(teamRegistryURL, idChain, stableID, did) {
    if (idChain === void 0 || idChain === null) return teamRegistryURL;
    let chain;
    try {
      const decoded = decodeIdChain(new TextEncoder().encode(canonicalJSONValue(idChain, "invalid chain")));
      if (!decoded.ok) return teamRegistryURL;
      chain = decoded.value;
    } catch {
      return teamRegistryURL;
    }
    const subject = { id: stableID, did_key: did, team_member_did_aw: null, team_member_did_key: null };
    const plan = idStatusRequest(chain, subject);
    if (plan.lookup !== "status") return teamRegistryURL;
    const domain = plan.request.domain;
    let authority;
    try {
      authority = await discoverAuthoritativeRegistry(domain, this.reads.resolveTxt, null);
    } catch {
      return null;
    }
    if (!authority.registryURL) return teamRegistryURL;
    if (isFrozenRegistry(authority.registryURL)) return null;
    let selected;
    try {
      selected = canonicalServerOrigin(authority.registryURL);
    } catch {
      return null;
    }
    if (selected === canonicalServerOrigin(teamRegistryURL)) return teamRegistryURL;
    if (!authority.controllerDid) return null;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5e3);
    try {
      const response = await this.reads.fetch(`${selected}/v1/id-certificates/status`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(plan.request),
        redirect: "error",
        signal: controller.signal
      });
      if (!response.ok) return null;
      const status = await readBoundedJSON(response);
      if (!status || typeof status !== "object" || Array.isArray(status)) return null;
      const evidence = {
        status,
        age_seconds: 0,
        namespace_authority: { domain, dns_name: authority.dnsName, inherited: authority.inherited, controller_key: authority.controllerDid }
      };
      return verifyIdChain(chain, subject, evidence).identity_valid === true ? selected : null;
    } catch {
      return null;
    } finally {
      clearTimeout(timer);
    }
  }
  /**
   * Whether stableID is enrolled. Key and enrollment come from one answer
   * (docs/id-certificates.md), so the one that proved the key did says it, for a
   * minute; older, or without it, that same registry is asked again. No other
   * registry's word counts, nor an older one of its own.
   */
  async enrollmentAt(registryURL, stableID, did, proved) {
    const age = this.now() - (proved?.readAt ?? NaN);
    if (proved && age >= 0 && age <= ENROLLMENT_MAX_AGE_MS) return { state: proved.state, domain: proved.domain };
    try {
      const answer = await this.resolveDidKey(registryURL, stableID, true);
      if (answer.did_aw === stableID && answer.current_did_key === did) return keyResponseIdTree(answer);
    } catch {
    }
    return { state: "unknown", domain: null };
  }
  async verifyStableIdentityAtRegistry(registryURL, stableID, expectedCurrentDidKey, fresh = false, early) {
    let resolution;
    try {
      resolution = await this.resolveDidKey(registryURL, stableID, fresh, early);
    } catch (error) {
      return { outcome: "OK_DEGRADED", error: String(error), countsForNone: answered(error) || error instanceof NotAsked };
    }
    const expectedKey = expectedCurrentDidKey.trim();
    if (expectedKey && resolution.current_did_key !== expectedKey && !fresh) {
      const readKey = `key:${registryURL}|${stableID}`;
      const claim2 = this.claimForcedRead(readKey);
      if (!claim2.allowed && claim2.lastFailed) {
        return {
          outcome: "STALE_CACHE",
          currentDidKey: resolution.current_did_key,
          error: "registry key could not be read again in this interval"
        };
      }
      if (claim2.allowed) {
        const staleKey = resolution.current_did_key;
        try {
          resolution = await this.resolveDidKey(registryURL, stableID, true);
          this.recordForcedRead(readKey);
        } catch (error) {
          this.recordForcedRead(readKey, error);
          return { outcome: "STALE_CACHE", currentDidKey: staleKey, error: String(error), countsForNone: answered(error) || error instanceof NotAsked };
        }
      }
    }
    if (resolution.did_aw !== stableID) {
      return { outcome: "HARD_ERROR", error: "registry key did:aw mismatch" };
    }
    if (resolution.log_head && datedAhead(resolution.log_head, this.now())) {
      return { outcome: "OK_DEGRADED", error: DATED_AHEAD, countsForNone: true };
    }
    const kept = this.keyCache.get(registryKey(registryURL, stableID));
    const readAt = kept?.value === resolution ? kept.expiresAt - REGISTRY_KEY_TTL_MS : this.now();
    const verified = await this.verifyCurrentKey(registryURL, stableID, resolution);
    return verified.outcome === "OK_VERIFIED" && expectedKey && resolution.current_did_key !== expectedKey ? { ...verified, outcome: "HARD_ERROR", error: "registry key does not match the signed current key" } : { ...verified, enrollment: { ...keyResponseIdTree(resolution), readAt } };
  }
  /** The key that a registry gives for stableID, by the head it gives with it or by the whole log. */
  async verifyCurrentKey(registryURL, stableID, resolution) {
    const cached = this.headCache.get(registryKey(registryURL, stableID));
    const verification = verifyDidKeyResolution(resolution, cached, this.now());
    if (verification.outcome === "OK_VERIFIED" && verification.nextHead) {
      this.headCache.set(registryKey(registryURL, stableID), verification.nextHead);
    }
    if (verification.outcome === "OK_DEGRADED" && !verification.error) {
      return this.verifyStableIdentityViaFullLog(
        registryURL,
        stableID,
        resolution.current_did_key
      );
    }
    return {
      outcome: verification.outcome,
      currentDidKey: resolution.current_did_key,
      error: verification.error,
      verifiedHead: verification.nextHead
    };
  }
  /**
   * Install a previously verified log head as the anti-rollback anchor for
   * stableID at registryURL. Callers restore it from the persisted checkpoint
   * so a restart does not forget which sequence was already verified — without
   * it a registry can serve a valid truncated prefix and roll a rotated identity
   * back to a retired key (default-aajc.8). Seeding never moves the anchor
   * backwards.
   */
  seedVerifiedHead(registryURL, stableID, head) {
    const id = stableID.trim();
    if (!id || !head || !isValidDidLogSequence(head.seq) || !isLowerHex(head.entryHash.trim())) return;
    const key = registryKey(registryURL, id);
    const existing = this.headCache.get(key);
    if (existing && existing.seq >= head.seq) return;
    this.headCache.set(key, head);
  }
  async verifyStableIdentityViaFullLog(registryURL, stableID, currentDidKey) {
    let log;
    try {
      log = await this.readDidLog(registryURL, stableID);
    } catch (error2) {
      return { outcome: "OK_DEGRADED", currentDidKey, error: String(error2), countsForNone: answered(error2) || error2 instanceof NotAsked };
    }
    const { entries, head, error } = log;
    if (error) {
      return { outcome: "HARD_ERROR", currentDidKey, error };
    }
    if (entries.some((entry) => datedAhead(entry, this.now()))) {
      return { outcome: "OK_DEGRADED", error: DATED_AHEAD, countsForNone: true };
    }
    if (!head) {
      return { outcome: "OK_DEGRADED", currentDidKey, error: "missing verified audit log head" };
    }
    if (head.currentDidKey.trim() !== currentDidKey.trim()) {
      return { outcome: "HARD_ERROR", currentDidKey, error: "audit log current did:key mismatch" };
    }
    const checkpoint = this.headCache.get(registryKey(registryURL, stableID));
    if (checkpoint) {
      if (head.seq < checkpoint.seq) {
        return { outcome: "HARD_ERROR", currentDidKey, error: "audit log behind verified checkpoint" };
      }
      if (!didLogContainsEntry(entries, checkpoint.seq, checkpoint.entryHash)) {
        return {
          outcome: "HARD_ERROR",
          currentDidKey,
          error: "audit log does not extend verified checkpoint"
        };
      }
    }
    this.headCache.set(registryKey(registryURL, stableID), head);
    return { outcome: "OK_VERIFIED", currentDidKey, verifiedHead: head };
  }
  /**
   * Every key that stableID has had by registryURL's own log, which must end in
   * current and hold the head that was verified. Undefined for one that
   * could not be read, does not verify, or moved on meanwhile.
   */
  async historyKeys(registryURL, stableID, current, verified) {
    let log;
    try {
      log = await this.readDidLog(registryURL, stableID);
    } catch {
      return void 0;
    }
    const { entries, head, error } = log;
    if (error || !head || entries.some((entry) => datedAhead(entry, this.now()))) return void 0;
    if (head.currentDidKey !== current || verified && !didLogContainsEntry(entries, verified.seq, verified.entryHash)) return void 0;
    return entries.map((entry) => entry.new_did_key);
  }
  /** An ID's whole log, read and checked in the time of one question. */
  async readDidLog(registryURL, stableID) {
    return this.getJSON(
      registryURL,
      `/v1/did/${pathSafeSegment(stableID)}/log`,
      true,
      (answer) => Array.isArray(answer) && answer.length > 0 && answer.every((entry) => named(entry, "new_did_key", "entry_hash")),
      async (entries, signal) => {
        const key = `${stableID} ${bytesToHex2(sha256(new TextEncoder().encode(JSON.stringify(entries))))}`;
        const bad = this.badLogs.get(key);
        if (bad && this.now() - bad.at < BAD_LOG_MS) return { entries, error: bad.error };
        const check = await checkDidLogInPieces(stableID, entries, this.now(), signal);
        if (check.error) this.badLogs.set(key, { at: this.now(), error: check.error });
        return { entries, ...check };
      }
    );
  }
  async resolveAddressIdentity(address) {
    const identity = await this.resolveIdentity(address);
    return { did: identity.did, stableID: identity.stableID };
  }
  /**
   * Whose address it is, as its domain's registry says, and that ID's key there.
   * Without withKey the key is not read, and did is "": of a sender with a
   * permanent ID, the ID's home says the key (docs/trust-model.md).
   */
  async resolveIdentity(address, withKey = true) {
    const split2 = splitRegistryAddress(address);
    if (!split2) {
      throw new Error(`invalid address ${address}`);
    }
    const authority = await this.discoverAuthority(split2.domain);
    const resolvedAddress = await this.resolveAddress(split2.domain, split2.name);
    const holder = {
      stableID: resolvedAddress.response.did_aw,
      address: `${split2.domain}/${split2.name}`,
      controllerDid: authority.controllerDid,
      custody: "self",
      identityScope: "global"
    };
    if (!withKey) return { did: "", ...holder };
    const resolution = await this.resolveDidKey(resolvedAddress.registryURL, resolvedAddress.response.did_aw);
    if (resolution.did_aw !== resolvedAddress.response.did_aw) {
      throw new Error("registry key did:aw mismatch");
    }
    if (resolvedAddress.response.current_did_key.trim() && resolvedAddress.response.current_did_key !== resolution.current_did_key) {
      throw new Error("registry address/key mismatch");
    }
    const verification = verifyDidKeyResolution(
      resolution,
      this.headCache.get(registryKey(resolvedAddress.registryURL, resolvedAddress.response.did_aw)),
      this.now()
    );
    if (verification.outcome === "HARD_ERROR") {
      throw new Error(verification.error || "invalid log head");
    }
    if (verification.outcome === "OK_VERIFIED" && verification.nextHead) {
      this.headCache.set(registryKey(resolvedAddress.registryURL, resolvedAddress.response.did_aw), verification.nextHead);
    }
    return { did: resolution.current_did_key, ...holder };
  }
  async discoverRegistry(domain) {
    return (await this.discoverAuthority(domain)).registryURL;
  }
  async discoverAuthority(domain) {
    domain = canonicalizeDomain(domain);
    if (this.ownRegistryURL && domain === this.ownDomain) {
      return {
        controllerDid: "",
        registryURL: this.ownRegistryURL,
        dnsName: awidTXTName(domain),
        inherited: false
      };
    }
    const cached = this.registryCache.get(domain);
    if (cached && this.now() <= cached.expiresAt) {
      return cached.value;
    }
    let authority;
    try {
      authority = await discoverAuthoritativeRegistry(domain, this.reads.resolveTxt, this.defaultRegistryURL);
      this.failedDomains.delete(domain);
    } catch (error) {
      if (!this.failedDomains.has(domain)) {
        this.failedDomains.set(domain, true);
        console.error(`aweb: the registry of ${quoted(domain)} could not be looked up, so its senders cannot be checked now: ${quoted(error instanceof Error ? error.message : String(error))}`);
      }
      throw error;
    }
    const resolvedAuthority = this.defaultRegistryURL === null ? selectedRegistryAuthority(authority, this.fallbackRegistryURL) : !authority.controllerDid && this.fallbackRegistryURL ? { ...authority, registryURL: this.fallbackRegistryURL } : authority;
    this.registryCache.set(domain, {
      value: resolvedAuthority,
      expiresAt: this.now() + REGISTRY_DISCOVERY_TTL_MS
    });
    return resolvedAuthority;
  }
  async resolveAddress(domain, name, fresh = false) {
    const key = `${domain}/${name}`;
    const cached = this.addressCache.get(key);
    if (!fresh && cached && this.now() <= cached.expiresAt) {
      return cached.value;
    }
    const registryURL = await this.discoverRegistry(domain);
    const response = await this.getJSON(
      registryURL,
      `/v1/namespaces/${pathSafeSegment(domain)}/addresses/${pathSafeSegment(name)}`,
      fresh,
      (answer) => named(answer, "did_aw")
    );
    const value = { registryURL, response };
    this.addressCache.set(key, { value, expiresAt: this.now() + REGISTRY_ADDRESS_TTL_MS });
    return value;
  }
  async resolveDidKey(registryURL, stableID, fresh = false, early) {
    const cached = this.keyCache.get(registryKey(registryURL, stableID));
    if (!fresh && cached && this.now() <= cached.expiresAt) {
      return cached.value;
    }
    if (fresh && early) {
      const answer = await early;
      if (answer.registryURL === registryURL) {
        this.keyCache.set(registryKey(registryURL, stableID), { value: answer.response, expiresAt: answer.readAt + REGISTRY_KEY_TTL_MS });
        return answer.response;
      }
    }
    const response = await this.readDidKey(registryURL, stableID, fresh);
    this.keyCache.set(registryKey(registryURL, stableID), {
      value: response,
      expiresAt: this.now() + REGISTRY_KEY_TTL_MS
    });
    return response;
  }
  /** Alone: a read that another check may not join, since how old it may be is its taker's rule. */
  readDidKey(registryURL, stableID, fresh, alone = false) {
    return this.getJSON(
      registryURL,
      `/v1/did/${pathSafeSegment(stableID)}/key`,
      fresh,
      (answer) => named(answer, "did_aw", "current_did_key"),
      async (answer) => answer,
      alone
    );
  }
  getJSON(baseURL, path, bypassCache, says, check, alone = false) {
    const headers = { Accept: "application/json", ...bypassCache ? { "Cache-Control": "no-cache" } : {} };
    return this.reads.read(`${baseURL.replace(/\/+$/, "")}${path}`, headers, async (response, signal) => {
      if (!response.ok) {
        throw Object.assign(
          new Error(await readSafeErrorExcerpt(response).catch(() => `${response.status}`)),
          { statusCode: response.status }
        );
      }
      let answer;
      try {
        answer = await readBoundedJSON(response);
      } catch {
        answer = void 0;
      }
      if (!isText(answer) || !says(answer)) throw new Error(`${new URL(baseURL).origin} gave an answer that names nobody`);
      return check ? check(answer, signal) : answer;
    }, alone);
  }
};
function isText(answer) {
  if (typeof answer === "string") return !/\p{Surrogate}/u.test(answer);
  return typeof answer !== "object" || answer === null || Object.entries(answer).every(([name, value]) => isText(name) && isText(value));
}
function named(answer, ...fields) {
  return typeof answer === "object" && answer !== null && fields.every((field) => typeof answer[field] === "string" && answer[field].trim() !== "");
}
async function discoverAuthoritativeRegistry(domain, resolveTxtImpl = dns2.resolveTxt, defaultRegistryURL = DEFAULT_AWID_REGISTRY_URL) {
  const canonical = canonicalizeDomain(domain);
  const candidates = candidateDomainsForLookup(canonical);
  for (const candidate of candidates) {
    const qname = awidTXTName(candidate);
    let records;
    try {
      records = await resolveTxtImpl(qname);
    } catch (error) {
      if (isTxtNotFound(error)) {
        continue;
      }
      throw error;
    }
    const awidRecords = records.map((parts) => parts.join("").trim()).filter((record) => record.startsWith("awid="));
    if (awidRecords.length === 0) {
      continue;
    }
    if (awidRecords.length > 1) {
      throw new Error(`multiple awid TXT records found at ${qname}`);
    }
    const authority = parseAwidTXTRecord(awidRecords[0], qname, defaultRegistryURL);
    return {
      ...authority,
      inherited: candidate !== canonical
    };
  }
  return {
    controllerDid: "",
    registryURL: defaultRegistryURL ?? "",
    dnsName: awidTXTName(domain),
    inherited: false
  };
}
function parseAwidTXTRecord(record, dnsName, defaultRegistryURL = DEFAULT_AWID_REGISTRY_URL) {
  const fields = /* @__PURE__ */ new Map();
  for (const rawPart of record.split(";")) {
    const part = rawPart.trim();
    if (!part.includes("=")) continue;
    const idx = part.indexOf("=");
    const key = part.slice(0, idx).trim();
    const value = part.slice(idx + 1).trim();
    if (fields.has(key)) {
      throw new Error(`duplicate ${key} field in awid TXT record`);
    }
    fields.set(key, value);
  }
  if (fields.get("awid") !== "v1") {
    throw new Error(`unsupported awid version: ${fields.get("awid") || ""}`);
  }
  const controller = (fields.get("controller") || "").trim();
  if (!controller) {
    throw new Error("missing controller field in awid TXT record");
  }
  extractPublicKey(controller);
  const registryValue = (fields.get("registry") || "").trim();
  const registryURL = registryValue ? validateRegistryOrigin(registryValue) : defaultRegistryURL ?? "";
  return {
    controllerDid: controller,
    registryURL,
    dnsName,
    inherited: false
  };
}
function awidTXTName(domain) {
  return `_awid.${canonicalizeDomain(domain)}`;
}
function candidateDomainsForLookup(domain) {
  const canonical = canonicalizeDomain(domain);
  if (!canonical) return [];
  const labels = canonical.split(".");
  const boundary = registeredDomainBoundary(canonical);
  const boundaryLabels = boundary.split(".");
  const maxIndex = Math.max(0, labels.length - boundaryLabels.length);
  const out = [];
  for (let index = 0; index <= maxIndex; index += 1) {
    out.push(labels.slice(index).join("."));
  }
  return out;
}
function registeredDomainBoundary(domain) {
  return canonicalizeDomain((0, import_tldts.getDomain)(domain) || domain);
}
function verifyDidKeyResolution(resolution, cached, nowMs) {
  if (!resolution.did_aw?.startsWith("did:aw:")) {
    return { outcome: "HARD_ERROR", error: `invalid did:aw ${resolution.did_aw}` };
  }
  try {
    extractPublicKey(resolution.current_did_key);
  } catch (error) {
    return { outcome: "HARD_ERROR", error: `invalid current did:key: ${error}` };
  }
  const head = resolution.log_head;
  if (!head) {
    return { outcome: "OK_DEGRADED" };
  }
  if (head.new_did_key !== resolution.current_did_key) {
    return { outcome: "HARD_ERROR", error: "log_head new_did_key mismatch" };
  }
  if (!isValidDidLogSequence(head.seq)) {
    return { outcome: "HARD_ERROR", error: "log_head seq must be a positive safe integer" };
  }
  if (head.seq === 1) {
    if (head.operation !== "create" && head.operation !== "register_did") {
      return { outcome: "HARD_ERROR", error: "seq=1 requires create/register_did operation" };
    }
    if (head.prev_entry_hash != null) {
      return { outcome: "HARD_ERROR", error: "seq=1 requires null prev_entry_hash" };
    }
    if (head.previous_did_key != null) {
      return { outcome: "HARD_ERROR", error: "seq=1 requires null previous_did_key" };
    }
    if (head.authorized_by !== head.new_did_key) {
      return { outcome: "HARD_ERROR", error: "genesis authorized_by must equal new_did_key" };
    }
    let genesisPub;
    try {
      genesisPub = extractPublicKey(head.new_did_key);
    } catch (error) {
      return { outcome: "HARD_ERROR", error: `invalid genesis new_did_key: ${error}` };
    }
    if (computeStableID(genesisPub) !== resolution.did_aw) {
      return { outcome: "HARD_ERROR", error: "did:aw not derived from genesis key" };
    }
  } else {
    if (head.operation !== "rotate_key") {
      return { outcome: "HARD_ERROR", error: "seq>1 requires rotate_key operation" };
    }
    if (!head.prev_entry_hash || !isLowerHex(head.prev_entry_hash)) {
      return { outcome: "HARD_ERROR", error: "seq>1 requires hex prev_entry_hash" };
    }
    if (!head.previous_did_key) {
      return { outcome: "HARD_ERROR", error: "seq>1 requires previous_did_key" };
    }
    try {
      extractPublicKey(head.previous_did_key);
    } catch (error) {
      return { outcome: "HARD_ERROR", error: `invalid previous_did_key: ${error}` };
    }
    if (head.authorized_by !== head.previous_did_key) {
      return { outcome: "HARD_ERROR", error: "rotation authorized_by must equal previous_did_key" };
    }
  }
  try {
    extractPublicKey(head.authorized_by);
  } catch (error) {
    return { outcome: "HARD_ERROR", error: `invalid authorized_by: ${error}` };
  }
  if (!isLowerHex(head.entry_hash) || !isLowerHex(head.state_hash)) {
    return { outcome: "HARD_ERROR", error: "invalid entry/state hash" };
  }
  if (head.state_hash !== stableIdentityStateHash(resolution.did_aw, head.new_did_key)) {
    return { outcome: "HARD_ERROR", error: "state_hash mismatch" };
  }
  if (!isCanonicalTimestamp(head.timestamp)) {
    return { outcome: "HARD_ERROR", error: "timestamp must be RFC3339 second precision" };
  }
  const payload = canonicalDidLogPayload(resolution.did_aw, head);
  const computedEntryHash = bytesToHex2(sha256(new TextEncoder().encode(payload)));
  if (computedEntryHash !== head.entry_hash) {
    return { outcome: "HARD_ERROR", error: "entry_hash mismatch" };
  }
  let validSignature = false;
  try {
    validSignature = verifyBytes({ signature: b64Decode2(head.signature), message: new TextEncoder().encode(payload), publicKey: extractPublicKey(head.authorized_by) });
  } catch (error) {
    return { outcome: "HARD_ERROR", error: String(error) };
  }
  if (!validSignature) {
    return { outcome: "HARD_ERROR", error: "invalid log_head signature" };
  }
  if (cached) {
    if (head.seq < cached.seq) {
      return { outcome: "HARD_ERROR", error: "log_head seq regression" };
    }
    if (head.seq === cached.seq && head.entry_hash !== cached.entryHash) {
      return { outcome: "HARD_ERROR", error: "log_head split view" };
    }
    if (head.seq === cached.seq + 1) {
      if (head.previous_did_key !== cached.currentDidKey) {
        return { outcome: "HARD_ERROR", error: "log_head previous_did_key discontinuity" };
      }
      if (head.prev_entry_hash !== cached.entryHash) {
        return { outcome: "HARD_ERROR", error: "log_head broken chain" };
      }
    }
    if (head.seq > cached.seq + 1) {
      return { outcome: "OK_DEGRADED" };
    }
  }
  if (head.seq > 1 && !cached) {
    return { outcome: "OK_DEGRADED" };
  }
  return {
    outcome: "OK_VERIFIED",
    nextHead: {
      seq: head.seq,
      entryHash: head.entry_hash,
      stateHash: head.state_hash,
      currentDidKey: resolution.current_did_key,
      fetchedAt: nowMs
    }
  };
}
function verifyDidLogEntries(didAW, entries, nowMs) {
  const check = checkDidLog(didAW, entries, nowMs);
  let step = check.next();
  while (!step.done) step = check.next();
  return step.value;
}
var logPieces = new Pieces();
async function checkDidLogInPieces(didAW, entries, nowMs, signal) {
  const check = checkDidLog(didAW, entries, nowMs);
  for (let left = entries.length; ; left -= LOG_PIECE) {
    await logPieces.turn(left);
    signal.throwIfAborted();
    for (let i = 0; i < LOG_PIECE; i += 1) {
      const step = check.next();
      if (step.done) return step.value;
    }
  }
}
function* checkDidLog(didAW, entries, nowMs) {
  didAW = didAW.trim();
  if (!didAW.startsWith("did:aw:")) {
    return { error: `invalid did:aw ${didAW}` };
  }
  if (entries.length === 0) {
    return { error: "missing audit log entries" };
  }
  let cached;
  for (let index = 0; index < entries.length; index += 1) {
    const entry = entries[index];
    const result = verifyDidKeyResolution(
      { did_aw: didAW, current_did_key: entry.new_did_key, log_head: entry },
      cached,
      nowMs
    );
    if (result.error) {
      return { error: result.error };
    }
    if (result.outcome !== "OK_VERIFIED" || !result.nextHead) {
      return { error: `unexpected verification outcome ${result.outcome} at seq ${entry.seq}` };
    }
    if (index === 0 && entry.seq !== 1) {
      return { error: "audit log must start at seq 1" };
    }
    if (index > 0 && entry.seq !== entries[index - 1].seq + 1) {
      return { error: `audit log sequence gap at seq ${entry.seq}` };
    }
    cached = result.nextHead;
    yield;
  }
  return { head: cached };
}
function stableIdentityStateHash(didAW, currentDidKey) {
  const payload = `{"current_did_key":"${escapeJSONString(currentDidKey)}","did_aw":"${escapeJSONString(didAW)}"}`;
  return bytesToHex2(sha256(new TextEncoder().encode(payload)));
}
function canonicalDidLogPayload(didAW, head) {
  const fields = [
    `"authorized_by":"${escapeJSONString(head.authorized_by)}"`,
    `"did_aw":"${escapeJSONString(didAW)}"`,
    `"new_did_key":"${escapeJSONString(head.new_did_key)}"`,
    `"operation":"${escapeJSONString(head.operation)}"`,
    `"prev_entry_hash":${head.prev_entry_hash == null ? "null" : `"${escapeJSONString(head.prev_entry_hash)}"`}`,
    `"previous_did_key":${head.previous_did_key == null ? "null" : `"${escapeJSONString(head.previous_did_key)}"`}`,
    `"seq":${head.seq}`,
    `"state_hash":"${escapeJSONString(head.state_hash)}"`,
    `"timestamp":"${escapeJSONString(head.timestamp)}"`
  ];
  return `{${fields.join(",")}}`;
}
function quoted(text2) {
  return JSON.stringify(text2.slice(0, 300)).replace(/[\u007f-\u009f\u2028\u2029]/g, (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, "0")}`);
}
function datedAhead(entry, nowMs) {
  return Date.parse(entry.timestamp) > nowMs + DATED_AHEAD_MAX_MS;
}
function canonicalizeDomain(domain) {
  return domain.trim().toLowerCase().replace(/\.$/, "");
}
function teamNamespace(teamID) {
  const parts = teamID.split(":");
  return parts.length === 2 && parts[0] && parts[1] ? parts[1] : "";
}
function splitRegistryAddress(address) {
  const trimmed = address.trim();
  const idx = trimmed.indexOf("/");
  if (idx <= 0) return null;
  const domain = canonicalizeDomain(trimmed.slice(0, idx));
  const name = trimmed.slice(idx + 1).trim();
  if (!domain || !name || name.includes("/")) return null;
  return { domain, name };
}
function isTxtNotFound(error) {
  const code = error?.code;
  return code === "ENOTFOUND" || code === "ENODATA" || code === "ENOENT";
}
function validateRegistryOrigin(value) {
  const canonical = canonicalServerOrigin(value);
  const url = new URL(canonical);
  const host = (url.hostname || "").toLowerCase();
  if (!host) {
    throw new Error("registry URL must include a host");
  }
  if (url.protocol !== "https:" && !isExplicitDevelopmentEnvironment()) {
    throw new Error("registry URL must use https unless APP_ENV=development");
  }
  if (host === "localhost" || host.endsWith(".localhost")) {
    throw new Error("registry URL must not target localhost");
  }
  if (isIP(host) !== 0) {
    throw new Error("registry URL must not use a literal IP address");
  }
  return canonical;
}
function isExplicitDevelopmentEnvironment() {
  for (const name of ["APP_ENV", "ENVIRONMENT"]) {
    const value = (process.env[name] || "").trim().toLowerCase();
    if (!value) continue;
    return value === "dev" || value === "development" || value === "local";
  }
  return false;
}
function canonicalServerOrigin(raw) {
  const value = raw.trim();
  if (!value) {
    throw new Error("server URL must be non-empty");
  }
  const url = new URL(value);
  const scheme = url.protocol.toLowerCase();
  if (scheme !== "http:" && scheme !== "https:") {
    throw new Error("server URL scheme must be http or https");
  }
  if (url.username || url.password) {
    throw new Error("server URL must not include userinfo");
  }
  if (url.search) {
    throw new Error("server URL must not include query or fragment");
  }
  if (url.hash) {
    throw new Error("server URL must not include query or fragment");
  }
  if (url.pathname && url.pathname !== "/") {
    throw new Error("server URL must not include a path");
  }
  const host = url.hostname.toLowerCase();
  if (!host) {
    throw new Error("server URL must include a host");
  }
  let port = url.port;
  if (scheme === "http:" && port === "80" || scheme === "https:" && port === "443") {
    port = "";
  }
  const hostOut = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
  return `${scheme}//${hostOut}${port ? `:${port}` : ""}`;
}
function isLowerHex(value) {
  return /^[0-9a-f]+$/.test(value.trim());
}
function isCanonicalTimestamp(value) {
  const trimmed = value.trim();
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(Z|[+-]\d{2}:\d{2})$/.test(trimmed)) {
    return false;
  }
  return !Number.isNaN(Date.parse(trimmed));
}
function b64Decode2(value) {
  return decodeRawStdBase64(value);
}
function bytesToHex2(bytes) {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}
function didLogContainsEntry(entries, seq2, entryHash) {
  const want = entryHash.trim();
  if (!want) return false;
  for (const entry of entries) {
    if (entry.seq === seq2) return String(entry.entry_hash ?? "").trim() === want;
  }
  return false;
}

// packages/channel-core/src/identity/pinstore.ts
var LAST_SEEN_COALESCE_MS = 6e4;
function lastSeenIsStale(previous, now) {
  const previousMs = Date.parse(previous);
  const nowMs = Date.parse(now);
  if (!Number.isFinite(previousMs) || !Number.isFinite(nowMs)) return true;
  return nowMs - previousMs >= LAST_SEEN_COALESCE_MS || nowMs < previousMs;
}
var ROOT_FIELDS = /* @__PURE__ */ new Set(["pins", "addresses"]);
var PIN_FIELDS = /* @__PURE__ */ new Set([
  "address",
  "handle",
  "stable_id",
  "did_key",
  "confirmed_by",
  "log_seq",
  "log_entry_hash",
  "first_seen",
  "last_seen",
  "server"
]);
var PinStore = class _PinStore {
  mutablePins = /* @__PURE__ */ new Map();
  addresses = /* @__PURE__ */ new Map();
  unknownRootFields = /* @__PURE__ */ new Map();
  // Object identity binds a pin to its preserved fields, so rekeying carries
  // them without a second key-migration invariant. Pin membership stays private
  // to prevent callers from replacing the object and silently losing that state.
  unknownPinFields = /* @__PURE__ */ new WeakMap();
  persistedYAML;
  operationTail = Promise.resolve();
  commitTail = Promise.resolve();
  pendingCommits = 0;
  undurable = false;
  constructor() {
    this.persistedYAML = this.toYAML();
  }
  get pins() {
    return this.mutablePins;
  }
  /** Check whether a DID matches the stored pin for a global address. */
  checkPin(address, did, identityScope) {
    if (identityScope === "local") return "skipped";
    const pinnedDID = this.addresses.get(address);
    if (pinnedDID === void 0) return "new";
    if (pinnedDID === did) return "ok";
    return "mismatch";
  }
  /**
   * Record or update a TOFU pin. Returns whether anything changed, which is what
   * decides if the caller must commit.
   *
   * A last_seen refresh is not a continuity claim — the same distinction Go draws
   * between commitContinuity and commitRefresh. Refreshing it on every accepted
   * message made every such message force a commit, and with several resident
   * processes sharing one known_agents.yaml that made CAS conflicts the steady
   * state, each one deferring a wake (aweb-abdk).
   *
   * last_seen is therefore advanced at most once per LAST_SEEN_COALESCE_MS. It is
   * left untouched inside that window rather than advanced-but-not-persisted, so
   * memory and disk keep agreeing; nothing reads the value to make a decision, so
   * the coarser resolution costs no behaviour.
   */
  storePin(did, address, handle, server) {
    const now = (/* @__PURE__ */ new Date()).toISOString().replace(/\.\d{3}Z$/, "Z");
    const existing = this.mutablePins.get(did);
    if (existing) {
      let changed = false;
      if (existing.address !== address) {
        this.addresses.delete(existing.address);
        this.addresses.set(address, did);
        existing.address = address;
        changed = true;
      }
      if (existing.handle !== handle) {
        existing.handle = handle;
        changed = true;
      }
      if (existing.server !== server) {
        existing.server = server;
        changed = true;
      }
      if (lastSeenIsStale(existing.last_seen, now)) {
        existing.last_seen = now;
        changed = true;
      }
      return changed;
    }
    this.mutablePins.set(did, {
      address,
      handle,
      first_seen: now,
      last_seen: now,
      server
    });
    this.addresses.set(address, did);
    return true;
  }
  rekeyPin(currentKey2, nextKey) {
    const pin = this.mutablePins.get(currentKey2);
    if (!pin) return { status: "missing" };
    if (currentKey2 === nextKey) return { status: "unchanged", pin };
    const occupied = this.mutablePins.get(nextKey);
    if (occupied && occupied !== pin) return { status: "conflict" };
    this.mutablePins.delete(currentKey2);
    this.mutablePins.set(nextKey, pin);
    for (const [address, pinKey] of this.addresses) {
      if (pinKey === currentKey2) this.addresses.set(address, nextKey);
    }
    return { status: "rekeyed", pin };
  }
  deletePin(key) {
    const removed = this.mutablePins.delete(key);
    if (!removed) return false;
    for (const [address, pinKey] of this.addresses) {
      if (pinKey === key) this.addresses.delete(address);
    }
    return true;
  }
  bindStableIdentity(currentKey2, stableID) {
    const rekey = this.rekeyPin(currentKey2, stableID);
    if ("pin" in rekey) rekey.pin.stable_id = stableID;
    return rekey;
  }
  /** Returns whether anything changed, so the caller can skip a needless commit. */
  recordVerifiedIdentity(pinKey, address, stableID, didKey) {
    let changed = this.storePin(pinKey, address, "", "");
    if (!stableID) return changed;
    const pin = this.mutablePins.get(pinKey);
    if (pin.stable_id !== stableID) {
      pin.stable_id = stableID;
      changed = true;
    }
    if (didKey && pin.did_key !== didKey) {
      pin.did_key = didKey;
      changed = true;
    }
    return changed;
  }
  /** Pin a sender whose address the registry confirmed belongs to it. */
  recordConfirmedIdentity(pinKey, address, stableID, didKey) {
    this.recordVerifiedIdentity(pinKey, address, stableID, didKey);
    this.mutablePins.get(pinKey).confirmed_by = "registry";
    return true;
  }
  replaceVerifiedIdentity(previousPinKey, pinKey, address, stableID, didKey) {
    const removed = previousPinKey ? this.deletePin(previousPinKey) : false;
    const recorded = this.recordVerifiedIdentity(pinKey, address, stableID, didKey);
    return removed || recorded;
  }
  /**
   * Clears the anchor an earlier client kept on the pin, once a checkpoint in
   * the per-registry map carries it. Returns whether the pin changed.
   */
  clearPinLogAnchor(stableID) {
    const pin = this.mutablePins.get(stableID);
    if (!pin || pin.log_seq === void 0 && pin.log_entry_hash === void 0) return false;
    delete pin.log_seq;
    delete pin.log_entry_hash;
    return true;
  }
  /** The registries holding a checkpoint for stableID. */
  identityCheckpointRegistries(stableID) {
    const heads = this.unknownRootFields.get("received_identity_heads");
    if (!heads || typeof heads !== "object" || Array.isArray(heads)) return [];
    return Object.entries(heads).filter(([, identities]) => !!identities && typeof identities === "object" && identities[stableID] !== void 0).map(([registryURL]) => registryURL);
  }
  // Keep a trust decision and its commit in one per-process critical section.
  // A CAS conflict can then replace stale in-memory state without racing another
  // decision that was computed from that state.
  async runExclusive(operation) {
    const attempt = this.operationTail.then(operation);
    this.operationTail = attempt.then(() => {
    }, () => {
    });
    return attempt;
  }
  /**
   * Submit this process's desired snapshot with the exact semantic baseline it
   * read. aw reloads and checks that precondition while holding the shared file
   * lock. Concurrent commits are queued so each successful desired snapshot
   * becomes the next precondition.
   */
  async commit(writer, path) {
    this.pendingCommits += 1;
    const attempt = this.commitTail.then(async () => {
      try {
        const desiredYAML = this.toYAML();
        await writer.compareAndSet(path, this.persistedYAML, desiredYAML);
        this.persistedYAML = desiredYAML;
        if (this.pendingCommits === 1) this.undurable = false;
      } catch (error) {
        this.undurable = true;
        throw error;
      } finally {
        this.pendingCommits -= 1;
      }
    });
    this.commitTail = attempt.catch(() => {
    });
    return attempt;
  }
  /** Whether a reader's joined stores had two histories of stableID from registryURL (docs/trust-model.md). Shared with Go, which writes the mark. */
  identityForkedAt(registryURL, stableID) {
    const marks = this.unknownRootFields.get("forked_identities");
    if (marks === void 0 || marks === null) return false;
    if (typeof marks !== "object" || Array.isArray(marks)) throw new Error("invalid fork marks");
    const identities = marks[registryURL];
    if (identities === void 0 || identities === null) return false;
    if (typeof identities !== "object" || Array.isArray(identities)) throw new Error("invalid fork marks");
    return identities[stableID] !== void 0;
  }
  // Shared with Go; addressless receive checkpoints never create address pins.
  receivedIdentityCheckpoint(registryURL, stableID) {
    const raw = this.unknownRootFields.get("received_identity_heads");
    if (raw === void 0) return void 0;
    const mapping = (value2) => {
      if (!value2 || typeof value2 !== "object" || Array.isArray(value2)) throw new Error("invalid received identity checkpoints");
      return value2;
    };
    const registry = mapping(raw)[registryURL];
    if (registry === void 0) return void 0;
    const value = mapping(registry)[stableID];
    if (value === void 0) return void 0;
    const head = mapping(value);
    if (!isValidDidLogSequence(head.Seq) || typeof head.EntryHash !== "string" || !/^[a-f0-9]{64}$/.test(head.EntryHash) || typeof head.CurrentDIDKey !== "string") {
      throw new Error("invalid received identity checkpoint");
    }
    extractPublicKey(head.CurrentDIDKey);
    return {
      seq: head.Seq,
      entryHash: head.EntryHash,
      currentDidKey: head.CurrentDIDKey,
      stateHash: "",
      fetchedAt: 0
    };
  }
  advanceReceivedIdentityCheckpoint(registryURL, stableID, head) {
    if (this.identityCheckpointRegistries(stableID).some((registry2) => registry2 !== registryURL)) {
      throw new Error("the ID has its state at another registry");
    }
    const previous = this.receivedIdentityCheckpoint(registryURL, stableID);
    if (previous && (head.seq < previous.seq || head.seq === previous.seq && head.entryHash !== previous.entryHash)) {
      throw new Error("received identity checkpoint rollback or fork");
    }
    if (previous?.seq === head.seq && previous.entryHash === head.entryHash) return false;
    const heads = this.unknownRootFields.get("received_identity_heads");
    const registry = heads?.[registryURL];
    this.unknownRootFields.set("received_identity_heads", { ...heads, [registryURL]: { ...registry, [stableID]: {
      Seq: head.seq,
      EntryHash: head.entryHash,
      CurrentDIDKey: head.currentDidKey,
      StateHash: head.stateHash,
      FetchedAt: new Date(head.fetchedAt).toISOString()
    } } });
    return true;
  }
  hasUndurableChanges() {
    return this.undurable || this.pendingCommits > 0;
  }
  // Adopt a native reread after aw refused a stale CAS. The refused desired
  // snapshot was never written and must not influence the next trust decision.
  replaceWithDurableState(source) {
    if (this.pendingCommits !== 0) {
      throw new Error("cannot replace pin store while a commit is pending");
    }
    this.mutablePins.clear();
    for (const [key, pin] of source.mutablePins) {
      this.mutablePins.set(key, pin);
      const unknown = source.unknownPinFields.get(pin);
      if (unknown) this.unknownPinFields.set(pin, new Map(unknown));
    }
    this.addresses.clear();
    for (const [address, pinKey] of source.addresses) this.addresses.set(address, pinKey);
    this.unknownRootFields = new Map(source.unknownRootFields);
    this.persistedYAML = source.persistedYAML;
    this.undurable = false;
  }
  /** Serialize to YAML (compatible with Go's known_agents.yaml). */
  toYAML() {
    const pinsObj = emptyRecord();
    for (const [key, pin] of this.mutablePins) {
      const pinObj = recordFromUnknown(this.unknownPinFields.get(pin));
      pinObj.address = pin.address;
      pinObj.handle = pin.handle;
      if (pin.stable_id !== void 0) pinObj.stable_id = pin.stable_id;
      if (pin.did_key !== void 0) pinObj.did_key = pin.did_key;
      if (pin.confirmed_by !== void 0) pinObj.confirmed_by = pin.confirmed_by;
      if (pin.log_seq !== void 0) pinObj.log_seq = pin.log_seq;
      if (pin.log_entry_hash !== void 0) pinObj.log_entry_hash = pin.log_entry_hash;
      pinObj.first_seen = pin.first_seen;
      pinObj.last_seen = pin.last_seen;
      pinObj.server = pin.server;
      pinsObj[key] = pinObj;
    }
    const addressesObj = emptyRecord();
    for (const [key, value] of this.addresses) addressesObj[key] = value;
    const root = recordFromUnknown(this.unknownRootFields);
    root.pins = pinsObj;
    root.addresses = addressesObj;
    return yaml.dump(root);
  }
  /**
   * Deserialize from YAML with strict schema validation. Throws on any
   * malformed input so a corrupt trust database fails closed rather than being
   * silently replaced by an empty store. js-yaml's default load rejects
   * duplicate mapping keys and unknown/unsafe tags.
   */
  static fromYAML(content) {
    let data;
    let hasAnchor = false;
    try {
      data = yaml.load(content, {
        schema: yaml.JSON_SCHEMA,
        listener(eventType, state) {
          if (eventType === "close" && state.anchor) {
            hasAnchor = true;
          }
        }
      });
    } catch (error) {
      const ex = error;
      const where = ex.mark ? ` at line ${(ex.mark.line ?? 0) + 1} column ${(ex.mark.column ?? 0) + 1}` : "";
      throw new Error(`pin store YAML is invalid${where}: ${ex.reason ?? "parse error"}`);
    }
    if (hasAnchor) {
      throw new Error("pin store YAML must not use anchors or aliases");
    }
    const store = new _PinStore();
    if (data === null || data === void 0) {
      throw new Error("pin store is empty or has no document (truncated?); an intentional empty store is '{}'");
    }
    if (typeof data !== "object" || Array.isArray(data)) {
      throw new Error("pin store root must be a mapping");
    }
    const root = data;
    rejectMergeKeys(root);
    store.unknownRootFields = collectUnknownFields(root, ROOT_FIELDS);
    if (root.pins !== void 0 && root.pins !== null) {
      if (typeof root.pins !== "object" || Array.isArray(root.pins)) {
        throw new Error("pin store 'pins' must be a mapping");
      }
      for (const [key, value] of Object.entries(root.pins)) {
        if (!key) throw new Error("pin store has an empty pin key");
        const pin = validatePin(key, value);
        store.mutablePins.set(key, pin);
        const unknown = collectUnknownFields(value, PIN_FIELDS);
        if (unknown.size > 0) store.unknownPinFields.set(pin, unknown);
      }
    }
    if (root.addresses !== void 0 && root.addresses !== null) {
      if (typeof root.addresses !== "object" || Array.isArray(root.addresses)) {
        throw new Error("pin store 'addresses' must be a mapping");
      }
      for (const [key, value] of Object.entries(root.addresses)) {
        if (!key) throw new Error("pin store has an empty address key");
        if (typeof value !== "string" || !value) {
          throw new Error(`pin store address '${key}' must reference a non-empty pin key`);
        }
        store.addresses.set(key, value);
      }
    }
    for (const [address, pinKey] of store.addresses) {
      const pin = store.mutablePins.get(pinKey);
      if (!pin) {
        throw new Error(`pin store address '${address}' references unknown pin`);
      }
      if (pin.address !== address) {
        throw new Error(
          `pin store reverse index for '${address}' points at a pin whose address is '${pin.address}'`
        );
      }
    }
    for (const [pinKey, pin] of store.mutablePins) {
      const mapped = store.addresses.get(pin.address);
      if (mapped === void 0) {
        throw new Error(
          `pin store pin '${pinKey}' claims address '${pin.address}' with no reverse index entry`
        );
      }
      if (mapped !== pinKey) {
        throw new Error(
          `pin store pin '${pinKey}' claims address '${pin.address}', but the reverse index points at '${mapped}'`
        );
      }
    }
    store.persistedYAML = store.toYAML();
    return store;
  }
};
function emptyRecord() {
  return /* @__PURE__ */ Object.create(null);
}
function recordFromUnknown(fields) {
  const record = emptyRecord();
  for (const [key, value] of fields ?? []) record[key] = value;
  return record;
}
function collectUnknownFields(source, knownFields) {
  const unknown = /* @__PURE__ */ new Map();
  for (const [key, value] of Object.entries(source)) {
    if (!knownFields.has(key)) unknown.set(key, value);
  }
  return unknown;
}
function rejectMergeKeys(value) {
  if (Array.isArray(value)) {
    for (const item of value) rejectMergeKeys(item);
    return;
  }
  if (typeof value !== "object" || value === null) return;
  for (const [key, child] of Object.entries(value)) {
    if (key === "<<") {
      throw new Error("pin store YAML must not use merge keys");
    }
    rejectMergeKeys(child);
  }
}
function validatePin(key, value) {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error(`pin '${key}' must be a mapping`);
  }
  const raw = value;
  const requireString = (field) => {
    const v = raw[field];
    if (typeof v !== "string" || v === "") {
      throw new Error(`pin '${key}' field '${field}' must be a non-empty string`);
    }
    return v;
  };
  const optionalString = (field) => {
    const v = raw[field];
    if (v === void 0 || v === null) return void 0;
    if (typeof v !== "string") {
      throw new Error(`pin '${key}' field '${field}' must be a string`);
    }
    return v;
  };
  const pin = {
    address: requireString("address"),
    handle: optionalString("handle") ?? "",
    first_seen: requireString("first_seen"),
    last_seen: requireString("last_seen"),
    server: optionalString("server") ?? ""
  };
  const stableId = optionalString("stable_id");
  if (stableId !== void 0) pin.stable_id = stableId;
  const didKey = optionalString("did_key");
  if (didKey !== void 0) pin.did_key = didKey;
  const confirmedBy = optionalString("confirmed_by");
  if (confirmedBy !== void 0) pin.confirmed_by = confirmedBy;
  const logSeq = raw["log_seq"];
  if (logSeq !== void 0 && logSeq !== null) {
    if (typeof logSeq !== "number" || !Number.isInteger(logSeq) || logSeq < 1) {
      throw new Error(`pin '${key}' field 'log_seq' must be a positive integer`);
    }
    pin.log_seq = logSeq;
  }
  const logEntryHash = optionalString("log_entry_hash");
  if (logEntryHash !== void 0) pin.log_entry_hash = logEntryHash;
  return pin;
}

// packages/channel-core/src/identity/received_id_chain.ts
function receivedIdSubject(message) {
  return { id: message.from_stable_id || message.from_did || "", did_key: message.from_did || "", team_member_did_aw: null, team_member_did_key: null };
}
async function readReceivedIdChain(message, authenticated, status) {
  const refused = (reason) => ({ outcome: "unknown", human_id: null, identity_valid: false, kind: null, reason });
  const subject = receivedIdSubject(message);
  if (!authenticated) return refused("subject_mismatch");
  let chain = null;
  if (message.id_chain !== void 0 && message.id_chain !== null) {
    let decoded;
    try {
      decoded = decodeIdChain(new TextEncoder().encode(canonicalJSONValue(message.id_chain, "invalid chain")));
    } catch {
      return refused("invalid_shape");
    }
    if (!decoded.ok) return refused(decoded.reason);
    chain = decoded.value;
    const preflight = verifyIdChain(chain, subject, null);
    if (preflight.reason !== "evidence_unavailable") return preflight;
  } else if (!subject.id.startsWith("did:aw:")) {
    return verifyIdChain(null, subject, null);
  }
  let domain;
  const enrollment = subject.id.startsWith("did:aw:") ? await status.enrollmentFor?.(subject.id) : void 0;
  if (chain && enrollment?.state === "enrolled" && enrollment.domain !== chain.certificates[0].certificate.domain) return refused("domain_mismatch");
  if (chain === null) {
    if (enrollment?.state === "not_enrolled") return { outcome: "unknown", human_id: null, identity_valid: null, kind: null, reason: "unregistered_identity" };
    if (enrollment?.state !== "enrolled" || !enrollment.domain) return verifyIdChain(null, subject, null);
    domain = enrollment.domain;
  }
  const evidence = await status.evidence(chain, subject, domain);
  const presented = verifyIdChain(chain, subject, evidence);
  if (chain && subject.id.startsWith("did:aw:") && (presented.outcome === "no_human" || presented.reason === "superseded_certificate" || presented.reason === "stale_issuer_key")) {
    const current = verifyIdChain(null, subject, evidence);
    if (current.outcome === "nearest_human") return current;
  }
  return presented;
}

// packages/channel-core/src/identity/trust.ts
var ANNOUNCEMENT_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1e3;
var AGENT_META_CACHE_TTL_MS = 60 * 60 * 1e3;
var AGENT_META_FAILURE_CACHE_MIN_MS = 3e4;
var AGENT_META_FAILURE_CACHE_JITTER_MS = 3e4;
var TEAM_ROSTER_CACHE_TTL_MS = 6e4;
var PRESENTATION_ROSTER_MAX_AGE_MS = 1e4;
var TEAM_ROSTER_FAILURE_BACKOFF_MIN_MS = 1e4;
var TEAM_ROSTER_FAILURE_BACKOFF_JITTER_MS = 2e4;
var MEMBER_LOOKUP_UNSUPPORTED = /* @__PURE__ */ Symbol("member lookup unsupported");
function lookupRefusal(error) {
  const status = error?.statusCode;
  if (status !== 404 && status !== 405) return void 0;
  if (status === 404) {
    try {
      const body = String(error.body ?? "");
      if (JSON.parse(body).detail?.code === "member_not_found") {
        return "member_not_found";
      }
    } catch {
    }
  }
  return MEMBER_LOOKUP_UNSUPPORTED;
}
var IncompleteTeamRosterError = class extends Error {
  constructor() {
    super("local alias is absent from an incomplete authenticated team roster");
  }
};
function isIncompleteRoster(roster) {
  return roster.truncated === true || roster.has_more === true || !!roster.next_cursor?.trim();
}
function normalizeIdentityScope(identityScope, legacyLifetime, defaultScope) {
  const normalizedScope = (identityScope || "").trim().toLowerCase();
  if (normalizedScope === "global" || normalizedScope === "local") return normalizedScope;
  const normalizedLegacy = (legacyLifetime || "").trim().toLowerCase();
  if (normalizedLegacy === "persistent") return "global";
  if (normalizedLegacy === "ephemeral") return "local";
  return defaultScope;
}
var SenderTrustManager = class {
  constructor(client, registry, teamID, selfDid, selfStableID = "", now = () => Date.now(), random = () => Math.random()) {
    this.client = client;
    this.registry = registry;
    this.teamID = teamID;
    this.selfDid = selfDid;
    this.selfStableID = selfStableID;
    this.now = now;
    this.random = random;
  }
  client;
  registry;
  teamID;
  selfDid;
  selfStableID;
  now;
  random;
  metaCache = new KeptAnswers().map();
  preparedMetadata = /* @__PURE__ */ new WeakSet();
  teamRosterCache;
  teamRosterRequest;
  memberLookupUnsupported = false;
  /** Reuse recent roster evidence for matching senders, with at most one refresh per presentation. */
  newPresentationRoster() {
    let reused;
    let refresh;
    return (alias, senderDID) => {
      if (refresh) return refresh;
      if (!reused) {
        const cached = this.teamRosterCache;
        if (cached && "roster" in cached) {
          const age = this.now() - cached.roster.receivedAt;
          if (age >= 0 && age <= PRESENTATION_ROSTER_MAX_AGE_MS) reused = cached.roster;
        }
      }
      const member = reused?.byAlias.get(alias);
      if (reused && senderDID && member?.did_key?.trim() === senderDID) {
        return Promise.resolve(reused);
      }
      refresh = this.resolveAuthenticatedTeamRoster(true);
      return refresh;
    };
  }
  /** A key rotation gave this identity another did:key; recipients are bound to it. */
  renewSelfDID(did) {
    this.selfDid = did;
  }
  /**
   * At a mail's event, beside the inbox read: begin the registry reads that the
   * checks of this mail make for the sender that the event names. They are the
   * checks' own requests, begun sooner; the checks still run on the message, and
   * the event is not authority. Only for a sender with no address: it is the one
   * whose key the delivery team's registry is asked for at every message.
   */
  startEarlySenderReads(stableID, address) {
    if (!this.teamID || !stableID.startsWith("did:aw:") || address.includes("/")) return void 0;
    this.registry.idStatus.refreshIfStale(stableID);
    return this.registry.startReceivedKeyRead(this.teamID, stableID);
  }
  /** keyFrom is what proved the sender's key (TrustResult): it says whether the ID is enrolled. */
  verifyResponsibility(message, authenticated, keyFrom) {
    return readReceivedIdChain(message, authenticated, {
      evidence: (chain, subject, domain) => this.registry.idStatus.evidence(chain, subject, domain),
      enrollmentFor: async (id) => keyFrom ? this.registry.enrollmentAt(keyFrom.registryURL, id, message.from_did || "", keyFrom.enrollment) : { state: "unknown", domain: null }
    });
  }
  async resolveTrustMetadata(verificationStatus, rawAddress, fromStableID, toDID, toStableID, context) {
    const status = this.checkRecipientBinding(statusToCheck(verificationStatus), toDID, toStableID);
    const trimmedAddress = rawAddress.trim();
    if (claimsNoPermanentID(fromStableID)) return void 0;
    if (context && !fromStableID && (this.teamID || context.senderMembership)) {
      const resolved2 = {
        trustAddress: this.canonicalTrustAddress(trimmedAddress),
        meta: this.unavailableAgentMeta(),
        receivedLocalSender: await this.checkSenderWithoutID(status, trimmedAddress, context)
      };
      this.preparedMetadata.add(resolved2);
      return resolved2;
    }
    if (context && context.senderAddress === "" && fromStableID?.startsWith("did:aw:")) {
      const resolved2 = {
        trustAddress: this.canonicalTrustAddress(trimmedAddress),
        meta: this.unavailableAgentMeta(),
        receivedSender: await this.prepareReceivedSender(status, fromStableID, context)
      };
      this.preparedMetadata.add(resolved2);
      return resolved2;
    }
    if (!status || !trimmedAddress) return void 0;
    if (context && !context.fromDID && isTrustedVerificationStatus(status)) {
      return void 0;
    }
    const rosterAlias = this.teamRosterAliasReference(trimmedAddress, !!fromStableID);
    const trustAddress = this.canonicalTrustAddress(trimmedAddress);
    const presentationRoster = rosterAlias !== void 0 && isTrustedVerificationStatus(status) ? context?.presentationRoster : void 0;
    const withID = !!fromStableID;
    let meta;
    if (presentationRoster) {
      meta = await this.resolveAgentMeta(
        trimmedAddress,
        withID,
        (alias) => presentationRoster(alias, context?.fromDID)
      );
    } else {
      meta = await this.resolveAgentMeta(trimmedAddress, withID);
    }
    const addressUnread = withID && !meta.resolved && meta.resolutionError === "unavailable";
    const stableIdentityCheck = context && (addressUnread || meta.resolved && meta.identityScope !== "local") ? await this.prepareStableIdentityRegistry(
      context.pinStore,
      status,
      context.verificationAddress,
      context.fromDID,
      fromStableID,
      addressUnread
    ) : void 0;
    const signedName = context && signsOnlyAName(context.signedName) ? signedLabel(context.signedName) : void 0;
    let nameStatus, receivedSender;
    if (signedName && withID) {
      const { registryURL, claimedAddress } = stableIdentityCheck?.result ?? {};
      if (!registryURL || claimedAddress) receivedSender = await this.prepareReceivedSender(status, fromStableID, context);
      else nameStatus = this.signedNameStatus(signedName, trimmedAddress, fromStableID, context.senderMembership);
    }
    const resolved = receivedSender ? { trustAddress, meta: this.unavailableAgentMeta(), receivedSender, withoutAddress: true } : { trustAddress, meta, stableIdentityCheck, nameStatus };
    this.preparedMetadata.add(resolved);
    return resolved;
  }
  async normalizeTrust(store, verificationStatus, rawAddress, fromDID, fromStableID, toDID, toStableID, rotationAnnouncement, replacementAnnouncement, verificationAddress, resolvedMetadata) {
    let resolved = this.consumeResolvedMetadata(rawAddress, resolvedMetadata);
    if (resolved && this.requiresStableIdentityCheck(
      this.checkRecipientBinding(verificationStatus, toDID, toStableID),
      fromDID,
      fromStableID
    ) && resolved.meta.identityScope !== "local" && !resolved.stableIdentityCheck && !resolved.receivedSender) {
      resolved = void 0;
    }
    if (!resolved) {
      const prepared = await this.resolveTrustMetadata(
        verificationStatus,
        rawAddress,
        fromStableID,
        toDID,
        toStableID,
        {
          pinStore: store,
          fromDID,
          verificationAddress: (verificationAddress || rawAddress).trim()
        }
      );
      resolved = this.consumeResolvedMetadata(rawAddress, prepared);
    }
    return checkedAsVerified(verificationStatus, (status) => this.normalizeTrustDecision(
      store,
      status,
      rawAddress,
      fromDID,
      fromStableID,
      toDID,
      toStableID,
      rotationAnnouncement,
      replacementAnnouncement,
      resolved
    ));
  }
  async normalizeResolvedTrust(store, verificationStatus, rawAddress, fromDID, fromStableID, toDID, toStableID, rotationAnnouncement, replacementAnnouncement, _verificationAddress, resolvedMetadata) {
    const resolved = this.consumeResolvedMetadata(rawAddress, resolvedMetadata);
    const result = checkedAsVerified(verificationStatus, (status) => this.normalizeTrustDecision(
      store,
      status,
      rawAddress,
      fromDID,
      fromStableID,
      toDID,
      toStableID,
      rotationAnnouncement,
      replacementAnnouncement,
      resolved
    ));
    const { registryURL, enrollment } = (resolved?.receivedSender?.answer ?? resolved?.stableIdentityCheck)?.result ?? {};
    return {
      ...result,
      ...registryURL && isTrustedVerificationStatus(result.status) ? { keyFrom: { registryURL, ...enrollment ? { enrollment } : {} } } : {},
      ...resolved?.withoutAddress ? { withoutAddress: true } : {}
    };
  }
  consumeResolvedMetadata(rawAddress, resolvedMetadata) {
    if (!resolvedMetadata || !this.preparedMetadata.delete(resolvedMetadata)) return void 0;
    return resolvedMetadata.trustAddress === this.canonicalTrustAddress(rawAddress) ? resolvedMetadata : void 0;
  }
  normalizeTrustDecision(store, verificationStatus, rawAddress, fromDID, fromStableID, toDID, toStableID, rotationAnnouncement, replacementAnnouncement, resolved) {
    let status = this.checkRecipientBinding(verificationStatus, toDID, toStableID);
    const acceptedInput = isTrustedVerificationStatus(verificationStatus);
    const recipientBindingMismatch = acceptedInput && status === "identity_mismatch";
    if (acceptedInput && claimsNoPermanentID(fromStableID)) return { status: "identity_mismatch", stored: false };
    if (resolved?.receivedLocalSender) {
      const local = resolved.receivedLocalSender;
      if (!acceptedInput || recipientBindingMismatch) return { status, stored: false };
      if (local.did !== fromDID || fromStableID) return { status: "verification_stale", stored: false };
      return { status: local.status, stored: false };
    }
    if (resolved?.receivedSender) {
      const received = resolved.receivedSender;
      if (!acceptedInput || recipientBindingMismatch || !fromDID) return { status, stored: false };
      if (received.fromDID !== fromDID || received.stableID !== fromStableID) {
        return { status: "verification_stale", stored: false };
      }
      if (!received.answer) return { status: received.status, stored: false };
      const judged2 = this.judgeIdentity(store, received.stableID, fromDID, received.answer, { rowKey: received.rowKey });
      if (judged2.moved) return { status: judged2.status, stored: false, moved: true };
      const recorded2 = judged2.record && this.recordState(store, received.stableID, judged2.record);
      return { status: recorded2 === "refused" && judged2.status === "verified" ? "verification_stale" : judged2.status, stored: recorded2 === true };
    }
    if (!status || !rawAddress.trim()) return { status, stored: false };
    const acceptedSignature = isTrustedVerificationStatus(status);
    if (!acceptedSignature || recipientBindingMismatch || !fromDID) return { status, stored: false };
    const trustAddress = this.canonicalTrustAddress(rawAddress);
    const meta = resolved?.meta || this.unavailableAgentMeta();
    if (!meta.resolved) {
      if (meta.resolutionError === "unavailable" && !fromStableID && store.addresses.get(trustAddress) === fromDID) {
        return { status, stored: false };
      }
      if (meta.resolutionError === "not_found" && this.pinnedToKey(store, trustAddress, fromDID, fromStableID)) {
        return { status: "verification_stale", stored: false };
      }
      if (meta.resolutionError !== "unavailable" || !resolved?.stableIdentityCheck) return this.unresolvedMetadataResult(meta);
    }
    if (meta.identityScope === "local") return { status: "identity_mismatch", stored: false };
    if (!this.requiresStableIdentityCheck(status, fromDID, fromStableID)) {
      return this.checkTOFUPinWithMeta(
        store,
        status,
        rawAddress.trim(),
        trustAddress,
        fromDID,
        fromStableID,
        rotationAnnouncement,
        replacementAnnouncement,
        meta,
        { confirmedCurrentKey: false }
      );
    }
    if (!resolved?.stableIdentityCheck) return { status: "verification_stale", stored: false };
    const judged = this.judgeIdentity(store, fromStableID, fromDID, resolved.stableIdentityCheck, { address: trustAddress });
    if (judged.moved) return { status: judged.status, stored: false, moved: true };
    const holder = store.addresses.get(trustAddress);
    const another = meta.resolved && holder !== void 0 && holder !== fromStableID && holder !== fromDID && !this.verifyReplacementAnnouncement(trustAddress, replacementAnnouncement, fromDID, holder, meta);
    const verdict = another ? "identity_mismatch" : judged.status === "verified" && resolved.nameStatus ? resolved.nameStatus : judged.status === "verification_stale" && meta.resolved && meta.stableID !== fromStableID && !resolved.stableIdentityCheck.result.claimedAddress ? "identity_mismatch" : judged.status;
    const recorded = judged.record && (verdict === "verified" || !judged.makesHome) ? this.recordState(store, fromStableID, judged.record) : false;
    if (verdict !== "verified") return { status: verdict, stored: recorded === true };
    if (recorded === "refused") return { status: "verification_stale", stored: false };
    if (!judged.record) return { status, stored: false };
    const pinResult = this.checkTOFUPinWithMeta(
      store,
      status,
      rawAddress.trim(),
      trustAddress,
      fromDID,
      fromStableID,
      rotationAnnouncement,
      replacementAnnouncement,
      meta.resolved ? meta : { ...meta, stableID: fromStableID, resolved: true },
      { confirmedCurrentKey: true }
    );
    return recorded ? { ...pinResult, stored: true } : pinResult;
  }
  /**
   * A sender whose message claims no permanent ID (docs/identity-messaging-contract.md,
   * "Received cross-team local senders"): verified only by an active member row that
   * names the key that signed. What the message signs of its sender, a name and a
   * team, is compared with the row and never looked up. Where the service holds no
   * row, the reader's own team is asked for the one member of the row's name: that
   * can contradict the sender and never verify them, for it says nothing of the
   * standing of their certificate.
   */
  async checkSenderWithoutID(status, rawAddress, context) {
    const fromDID = context.fromDID || "";
    const result = { did: fromDID, status: status || "unverified" };
    if (!isTrustedVerificationStatus(result.status)) return result;
    const member = context.senderMembership;
    const signedTeam = context.senderTeamID || "";
    const label = signedLabel(context.signedName ?? context.verificationAddress);
    const teams = [member?.team_id, signedTeam].filter((team) => !!team);
    const contradicted = !!member?.member_did_aw || member?.state === "inactive" || !!member?.member_did_key && member.member_did_key !== fromDID || !!context.projectedSenderDID && context.projectedSenderDID !== fromDID || new Set(teams).size > 1 || !!label.did && label.did !== fromDID || !!label.name && !!member?.member_alias && label.name !== member.member_alias || !!label.team && teams.some((team) => label.team !== team && label.team !== teamNamespace(team));
    if (contradicted) return { ...result, status: "identity_mismatch" };
    if (member?.state === "active" && teamNamespace(member.team_id) && member.member_did_key && member.member_alias && context.projectedSenderDID) {
      try {
        extractPublicKey(fromDID);
      } catch {
        return { ...result, status: "identity_mismatch" };
      }
      return result;
    }
    const ofOwnTeam = signedTeam ? signedTeam === this.teamID : !label.team || label.team === this.teamID || label.team === teamNamespace(this.teamID);
    const name = context.senderName ?? rawAddress;
    const stranger = !member?.team_id && ofOwnTeam && await this.contradictedByTeam(name, fromDID);
    return { ...result, status: stranger ? "identity_mismatch" : "verification_stale" };
  }
  /** Whether the reader's own team has no member of this name, or one with another key. */
  async contradictedByTeam(name, did) {
    if (!name || !(this.client.hasTeamRosterAuth?.(this.teamID) ?? this.client.hasTeamCertificateAuth?.(this.teamID))) return false;
    try {
      const member = await this.lookupMember(name);
      return member === null || !!member?.did_key && member.did_key !== did;
    } catch {
      return false;
    }
  }
  /**
   * Whether a name that the message signs is the sender's, whose address was
   * confirmed: the name in that address, or theirs as an active member of a team.
   */
  signedNameStatus({ did, name }, address, stableID, row) {
    if (did || !name || name.toLowerCase() === address.slice(address.lastIndexOf("/") + 1).toLowerCase()) return void 0;
    const alias = row?.state === "active" && row.member_did_aw === stableID ? row.member_alias : void 0;
    return alias === name ? void 0 : alias ? "identity_mismatch" : "verification_stale";
  }
  async prepareReceivedSender(status, stableID, context) {
    const check = { fromDID: context.fromDID || "", stableID, status: status || "unverified" };
    if (!isTrustedVerificationStatus(check.status) || !context.fromDID) return check;
    const membership = context.senderMembership;
    check.status = "verification_stale";
    if (!membership || membership.state === "unknown") return check;
    if (membership.state !== "active" || membership.member_did_aw !== stableID) {
      check.status = "identity_mismatch";
      return check;
    }
    if (!this.teamID || membership.team_id !== this.teamID) return check;
    if (signsOnlyAName(context.signedName)) {
      const { did, name } = signedLabel(context.signedName);
      if (!did && membership.member_alias && membership.member_alias !== name) {
        check.status = "identity_mismatch";
        return check;
      }
    }
    check.status = "verified";
    check.rowKey = membership.member_did_key || void 0;
    check.answer = await this.askIdentity(context.pinStore, stableID, context.fromDID, (home) => this.registry.verifyReceivedIdentity(this.teamID, stableID, context.fromDID, home, context.senderIdChain, context.earlyKeyRead));
    if (check.answer.result.error) console.error("aweb: received sender identity verification:", check.answer.result.error);
    return check;
  }
  checkRecipientBinding(status, toDID, toStableID) {
    if (!isTrustedVerificationStatus(status)) {
      return status;
    }
    const selfStableID = this.selfStableID.trim();
    const recipientStableID = (toStableID || "").trim();
    if (selfStableID && recipientStableID) {
      return recipientStableID.toLowerCase() === selfStableID.toLowerCase() ? status : "identity_mismatch";
    }
    const selfDID = this.selfDid.trim();
    const recipientDID = (toDID || "").trim();
    if (!recipientDID || !selfDID) {
      return status;
    }
    if (recipientDID.startsWith("did:aw:")) {
      if (recipientStableID) return status;
      if (selfStableID) {
        return recipientDID.toLowerCase() === selfStableID.toLowerCase() ? status : "identity_mismatch";
      }
      return status;
    }
    return recipientDID === selfDID ? status : "identity_mismatch";
  }
  requiresStableIdentityCheck(status, fromDID, fromStableID) {
    return status === "verified" && Boolean(fromDID) && Boolean(fromStableID?.startsWith("did:aw:"));
  }
  unavailableAgentMeta() {
    return {
      identityScope: "global",
      custody: "self",
      resolved: false,
      resolutionError: "unavailable"
    };
  }
  /**
   * Whether the address is pinned to this sender: to the key, for one who claims
   * no stable identity; else to the claimed identity with this key. An entry of
   * the key alone says nothing of an identity claimed beside it.
   */
  pinnedToKey(store, trustAddress, fromDID, fromStableID) {
    const pinKey = store.addresses.get(trustAddress);
    if (pinKey === void 0) return false;
    if (!fromStableID) return pinKey === fromDID;
    const pin = store.pins.get(pinKey);
    return pinKey === fromStableID ? pin?.did_key === fromDID : pinKey === fromDID && pin?.stable_id === fromStableID;
  }
  unresolvedMetadataResult(meta) {
    return {
      status: meta.resolutionError === "not_found" ? "identity_mismatch" : "verification_stale",
      stored: false
    };
  }
  /**
   * The home of stableID: the registry of the one state that this reader has of
   * it. No other registry's word about the ID's key is taken, and none adds a
   * state. States at several registries leave it open. A state that cannot be
   * read throws.
   */
  homeOf(store, stableID) {
    const registries = store.identityCheckpointRegistries(stableID);
    if (registries.length > 1) return "several";
    return registries.length === 0 ? void 0 : { registryURL: registries[0], head: store.receivedIdentityCheckpoint(registries[0], stableID) };
  }
  /** Whether the reader's entry for stableID is at trustAddress. */
  entryHolds(store, trustAddress, stableID) {
    const pinKey = store.addresses.get(trustAddress);
    return pinKey !== void 0 && (pinKey === stableID || store.pins.get(pinKey)?.stable_id === stableID);
  }
  /**
   * Whether a message under fromDID stays verified while the ID's home cannot be
   * read: only under the key of the state accepted there, not of the entry. From
   * an address, only from the one that the entry holds; without one, only when a
   * member row that names a key names this one.
   */
  silentHomeVouches(store, stableID, fromDID, way) {
    try {
      const home = this.homeOf(store, stableID);
      return !!home && home !== "several" && home.head.currentDidKey === fromDID && !store.identityForkedAt(home.registryURL, stableID) && ("address" in way ? this.entryHolds(store, way.address, stableID) : !way.rowKey || way.rowKey === fromDID);
    } catch {
      return false;
    }
  }
  /** The key of the entry for stableID, when a registry confirmed it. */
  confirmedEntryKey(store, stableID) {
    const pin = store.pins.get(stableID);
    return pin?.confirmed_by === "registry" ? pin.did_key : void 0;
  }
  /** Ask for the key of stableID, at its home when it has one, else where ask finds. */
  async askIdentity(store, stableID, fromDID, ask) {
    const unasked = { outcome: "OK_DEGRADED" };
    let home;
    try {
      home = this.homeOf(store, stableID);
    } catch (error) {
      return { result: { ...unasked, error: String(error) } };
    }
    if (home === "several") return { home, result: { ...unasked, error: "states of the sender's ID at more than one registry" } };
    const answer = { home, anchor: home ? void 0 : this.pinCheckpoint(store, stableID), result: await ask(home) };
    const { registryURL, currentDidKey: current, verifiedHead } = answer.result;
    const entryKey = home ? void 0 : this.confirmedEntryKey(store, stableID);
    if (registryURL && current && entryKey && (entryKey !== current || current !== fromDID)) {
      answer.history = await this.registry.historyKeys(registryURL, stableID, current, verifiedHead);
    }
    return answer;
  }
  /**
   * What the answer about stableID says of a message that fromDID signed
   * (docs/trust-model.md, "One ID, one home registry"). For the trust critical
   * section: decided on the newest state, and stale when that is not the one
   * that was asked about.
   */
  judgeIdentity(store, stableID, fromDID, answer, way) {
    const stale = { status: "verification_stale" }, mismatch = { status: "identity_mismatch" };
    const { result } = answer, { registryURL, currentDidKey: current, verifiedHead: head } = result;
    try {
      const home = this.homeOf(store, stableID);
      if (home === "several" || answer.home === "several") return stale;
      if (!registryURL) return result.outcome === "HARD_ERROR" ? mismatch : stale;
      if (home ? home.registryURL !== registryURL || !(this.sameCheckpoint(home.head, answer.home?.head) || this.sameCheckpoint(home.head, head)) : answer.home) return { ...stale, moved: true };
      if (!home && !this.sameCheckpoint(this.pinCheckpoint(store, stableID), answer.anchor)) return { ...stale, moved: true };
      if (store.identityForkedAt(registryURL, stableID)) return mismatch;
      const record = current && head ? { registryURL, head } : void 0;
      if (home) {
        const claimed = !result.claimedAddress || result.claimedAddress === "unread" && "address" in way && this.entryHolds(store, way.address, stableID);
        if (record) return { status: current !== fromDID ? "identity_mismatch" : claimed ? "verified" : "verification_stale", record };
        if (result.outcome === "HARD_ERROR") return mismatch;
        return !result.countsForNone && result.claimedAddress !== "anothers" && this.silentHomeVouches(store, stableID, fromDID, way) ? { status: "verified" } : stale;
      }
      const verified = record && current === fromDID;
      const entryKey = this.confirmedEntryKey(store, stableID);
      if (entryKey) {
        if (!("address" in way) || !this.entryHolds(store, way.address, stableID)) return stale;
        const contains = (key) => record && key === current || !!answer.history?.includes(key);
        if (!contains(entryKey)) return stale;
        if (!verified) return contains(fromDID) ? stale : mismatch;
      }
      if (verified) return { status: "verified", record, makesHome: true };
      return record || result.outcome === "HARD_ERROR" ? mismatch : stale;
    } catch (error) {
      console.error("aweb: sender state unavailable:", error);
      return stale;
    }
  }
  async prepareStableIdentityRegistry(store, status, trustAddress, fromDID, fromStableID, addressUnread) {
    if (!this.requiresStableIdentityCheck(status, fromDID, fromStableID)) return void 0;
    return this.askIdentity(store, fromStableID, fromDID, async (home) => addressUnread ? home ? this.registry.verifyAtHome(fromStableID, fromDID, home, "unread") : { outcome: "OK_DEGRADED" } : this.registry.verifyStableIdentity(trustAddress, fromStableID, fromDID, home, () => this.pinAnchorHead(store, fromStableID)));
  }
  /** The anchor an earlier client kept on the pin, offered as the seed it is carried from. */
  pinAnchorHead(store, stableID) {
    const anchor = this.pinCheckpoint(store, stableID);
    return anchor && {
      seq: anchor.seq,
      entryHash: anchor.entryHash,
      stateHash: "",
      currentDidKey: store.pins.get(stableID)?.did_key ?? "",
      fetchedAt: 0
    };
  }
  pinCheckpoint(store, stableID) {
    const pin = store.pins.get(stableID);
    if (!pin?.log_seq || !pin.log_entry_hash) return void 0;
    return { seq: pin.log_seq, entryHash: pin.log_entry_hash };
  }
  sameCheckpoint(left, right) {
    if (!left || !right) return left === right;
    return left.seq === right.seq && left.entryHash === right.entryHash;
  }
  /**
   * Record the state that a check established at the ID's home, or that makes
   * its registry the home. Only ever advances; a rollback, a fork or a state
   * that cannot be read is refused, and the message is then stale. A head
   * carried from the anchor kept on the pin clears the pin's copy.
   */
  recordState(store, stableID, { registryURL, head }) {
    if (!isValidDidLogSequence(head.seq) || !head.entryHash.trim()) return "refused";
    try {
      const advanced = store.advanceReceivedIdentityCheckpoint(registryURL, stableID, head);
      return store.clearPinLogAnchor(stableID) || advanced;
    } catch {
      return "refused";
    }
  }
  checkTOFUPinWithMeta(store, status, rawAddress, trustAddress, fromDID, fromStableID, rotationAnnouncement, replacementAnnouncement, meta, registry) {
    const registryConfirmedCurrentKey = registry.confirmedCurrentKey;
    if (!status || status !== "verified" && status !== "verified_custodial" || !fromDID || !trustAddress || !meta.resolved) {
      return { status, stored: false };
    }
    if (meta.custody === "custodial" && status === "verified") {
      status = "verified_custodial";
    }
    const confirmed = registryConfirmedCurrentKey || !!meta.did && meta.did === fromDID && (!fromStableID || meta.stableID === fromStableID);
    const unconfirmed = { status: !meta.did && fromStableID ? "verification_stale" : "identity_mismatch", stored: false };
    let pinKey = fromDID;
    if (fromStableID) {
      pinKey = fromStableID;
      const existingDID = store.addresses.get(trustAddress);
      if (existingDID === fromDID) {
        if (!confirmed) return unconfirmed;
        const rekey = store.bindStableIdentity(fromDID, fromStableID);
        if (rekey.status === "conflict") {
          pinKey = fromDID;
        }
      }
    }
    const pinResult = store.checkPin(trustAddress, pinKey, meta.identityScope);
    switch (pinResult) {
      case "new":
        if (!confirmed) return unconfirmed;
        store.recordConfirmedIdentity(pinKey, trustAddress, fromStableID, fromDID);
        return { status, stored: true };
      case "ok": {
        if (!fromStableID && meta.did && meta.did !== fromDID) {
          return { status: "identity_mismatch", stored: false };
        }
        if (fromStableID) {
          const pin = store.pins.get(pinKey);
          if (pin?.did_key && pin.did_key !== fromDID) {
            if (!registryConfirmedCurrentKey) return unconfirmed;
            store.recordVerifiedIdentity(pinKey, trustAddress, fromStableID, fromDID);
            return { status, stored: true };
          }
        }
        return { status, stored: store.recordVerifiedIdentity(pinKey, trustAddress, fromStableID, fromDID) };
      }
      case "mismatch": {
        const pinnedKey = store.addresses.get(trustAddress) || "";
        if (fromStableID && pinnedKey === fromStableID) {
          const pin = store.pins.get(pinnedKey);
          if (pin?.did_key === fromDID) {
            store.recordVerifiedIdentity(pinnedKey, trustAddress, fromStableID);
            return { status, stored: true };
          }
          if (!registryConfirmedCurrentKey) return unconfirmed;
          store.recordVerifiedIdentity(pinnedKey, trustAddress, fromStableID, fromDID);
          return { status, stored: true };
        }
        if (!fromStableID && this.verifyRotationAnnouncement(rotationAnnouncement, fromDID, pinnedKey) || this.verifyReplacementAnnouncement(trustAddress, replacementAnnouncement, fromDID, pinnedKey, meta)) {
          store.replaceVerifiedIdentity(pinnedKey, pinKey, trustAddress, fromStableID, fromDID);
          return { status, stored: true };
        }
        return { status: "identity_mismatch", stored: false };
      }
      case "skipped":
        return { status, stored: false };
    }
  }
  verifyRotationAnnouncement(announcement, messageDID, pinnedDID) {
    if (!announcement || !announcement.old_did || !announcement.new_did || !announcement.old_key_signature || !announcement.timestamp) {
      return false;
    }
    if (!isTimestampFresh(announcement.timestamp)) return false;
    if (announcement.new_did !== messageDID) return false;
    if (announcement.old_did !== pinnedDID) return false;
    try {
      const oldPub = extractPublicKey(announcement.old_did);
      return verifyBytes({ signature: b64Decode3(announcement.old_key_signature), message: new TextEncoder().encode(canonicalRotationJSON(announcement.old_did, announcement.new_did, announcement.timestamp)), publicKey: oldPub });
    } catch {
      return false;
    }
  }
  verifyReplacementAnnouncement(address, announcement, messageDID, pinnedDID, meta) {
    if (!announcement || !announcement.address || !announcement.old_did || !announcement.new_did || !announcement.controller_did || !announcement.timestamp || !announcement.controller_signature) {
      return false;
    }
    if (!isTimestampFresh(announcement.timestamp)) return false;
    if (announcement.address !== address || announcement.new_did !== messageDID || announcement.old_did !== pinnedDID) {
      return false;
    }
    if (!meta.controllerDid || meta.controllerDid !== announcement.controller_did) {
      return false;
    }
    try {
      const controllerPub = extractPublicKey(announcement.controller_did);
      return verifyBytes({ signature: b64Decode3(announcement.controller_signature), message: new TextEncoder().encode(
        canonicalReplacementJSON(
          announcement.address,
          announcement.controller_did,
          announcement.old_did,
          announcement.new_did,
          announcement.timestamp
        )
      ), publicKey: controllerPub });
    } catch {
      return false;
    }
  }
  canonicalTrustAddress(address) {
    const trimmed = address.trim();
    if (!trimmed) return "";
    if (trimmed.includes("/") || trimmed.includes("~")) {
      return trimmed;
    }
    return this.teamID ? `${this.teamID}/${trimmed}` : trimmed;
  }
  async resolveAgentMeta(address, withID, presentationRoster) {
    const rawAddress = address.trim();
    const trustAddress = this.canonicalTrustAddress(rawAddress);
    if (!trustAddress) {
      return { identityScope: "global", custody: "self", resolved: false };
    }
    const cacheKey = `${withID ? "id" : "key"}:${trustAddress}`;
    const cached = this.metaCache.get(cacheKey);
    if (!presentationRoster && cached && this.now() <= cached.expiresAt) return cached.meta;
    try {
      const identity = await this.resolveIdentity(rawAddress, withID, presentationRoster);
      const meta = {
        did: withID && identity.identityScope !== "local" ? void 0 : identity.did,
        stableID: identity.stableID,
        identityScope: identity.identityScope,
        custody: identity.custody || "self",
        controllerDid: identity.controllerDid,
        resolved: true
      };
      if (!presentationRoster) {
        this.metaCache.set(cacheKey, { meta, expiresAt: this.now() + AGENT_META_CACHE_TTL_MS });
      }
      return meta;
    } catch (error) {
      const statusCode = error?.statusCode;
      const meta = {
        identityScope: "global",
        custody: "self",
        resolved: false,
        resolutionError: error instanceof IncompleteTeamRosterError ? "incomplete" : statusCode === 404 ? "not_found" : "unavailable"
      };
      if (!presentationRoster) {
        this.metaCache.set(cacheKey, {
          meta,
          expiresAt: this.now() + this.jitteredTTL(
            AGENT_META_FAILURE_CACHE_MIN_MS,
            AGENT_META_FAILURE_CACHE_JITTER_MS
          )
        });
      }
      return meta;
    }
  }
  jitteredTTL(minimum, jitter) {
    const random = Math.max(0, Math.min(0.999999999, this.random()));
    return minimum + Math.floor(random * jitter);
  }
  /**
   * The member of the reader's team that address names. An address is no
   * membership: of a sender with a permanent ID, its domain's registry says whose
   * it is, for the reader's own domain too.
   */
  teamRosterAliasReference(address, withID) {
    if (withID && address.includes("/") && !address.trim().toLowerCase().startsWith(`${this.teamID.toLowerCase()}/`)) return void 0;
    const client = this.client;
    return teamRosterAliasReference(
      address,
      this.teamID,
      typeof client.hasTeamCertificateAuth === "function"
    );
  }
  async resolveIdentity(address, withID, presentationRoster) {
    const trimmed = address.trim();
    if (!trimmed) {
      throw new Error("missing address");
    }
    const localAlias = this.teamRosterAliasReference(trimmed, withID);
    if (localAlias === void 0) {
      if (trimmed.includes("/")) {
        return this.registry.resolveIdentity(trimmed, !withID);
      }
      throw new Error(`unsupported local address ${trimmed}`);
    }
    const qualifiedTeamPrefix = `${this.teamID.toLowerCase()}/`;
    if (!(this.client.hasTeamRosterAuth?.(this.teamID) ?? this.client.hasTeamCertificateAuth(this.teamID))) {
      throw new Error("team roster resolution requires authenticated team access");
    }
    const member = await this.lookupMember(localAlias);
    if (member === null) {
      throw Object.assign(new Error(`local alias ${localAlias} is not a current member of the authenticated team`), {
        statusCode: 404
      });
    }
    if (member !== void 0) return this.localIdentity(member, localAlias);
    const roster = presentationRoster ? await presentationRoster(localAlias) : await this.resolveAuthenticatedTeamRoster();
    const response = roster.byAlias.get(localAlias);
    if (!response) {
      if (roster.incomplete) throw new IncompleteTeamRosterError();
      if (trimmed.includes("/") && !trimmed.toLowerCase().startsWith(qualifiedTeamPrefix)) {
        return this.registry.resolveIdentity(trimmed, !withID);
      }
      throw Object.assign(new Error(`local alias ${localAlias} is absent from the authenticated team roster`), {
        statusCode: 404
      });
    }
    return this.localIdentity(response, localAlias);
  }
  /**
   * The member by alias, read fresh by key: the member, null for a definitive
   * absence (member_not_found, or a certificate out of standing, which the
   * roster omits too), or undefined when the server lacks the routes.
   */
  async lookupMember(alias) {
    if (this.memberLookupUnsupported || typeof this.client.memberByAlias !== "function") return void 0;
    let member;
    try {
      member = await this.client.memberByAlias(alias);
    } catch (error) {
      const refusal2 = lookupRefusal(error);
      if (refusal2 === "member_not_found") return null;
      if (refusal2 === MEMBER_LOOKUP_UNSUPPORTED) {
        this.memberLookupUnsupported = true;
        return void 0;
      }
      throw error;
    }
    if ((member.team_id || "").trim() !== this.teamID) {
      throw new Error("member lookup answered for another team");
    }
    if (member.standing === "inactive") return null;
    if (member.standing !== "active") {
      throw new Error(`member ${alias} standing is ${JSON.stringify(member.standing)}: retry`);
    }
    return member;
  }
  localIdentity(response, localAlias) {
    const did = (response.did_key || "").trim();
    if (did) {
      extractPublicKey(did);
    }
    return {
      did,
      stableID: response.did_aw,
      address: response.address || `${this.teamID}/${localAlias}`,
      custody: "self",
      identityScope: normalizeIdentityScope(response.identity_scope, response.lifetime, "local")
    };
  }
  async resolveAuthenticatedTeamRoster(forceRefresh = false) {
    const cached = this.teamRosterCache;
    if (cached && this.now() <= cached.expiresAt) {
      if ("error" in cached) throw cached.error;
      if (!forceRefresh) return cached.roster;
    }
    if (this.teamRosterRequest) return this.teamRosterRequest;
    const read = forceRefresh && typeof this.client.getFresh === "function" ? this.client.getFresh("/v1/agents") : this.client.get("/v1/agents");
    const request = read.then((roster) => {
      if ((roster.team_id || "").trim() !== this.teamID) {
        throw new Error("team roster response does not match the authenticated team");
      }
      const byAlias = /* @__PURE__ */ new Map();
      for (const agent of roster.agents ?? []) {
        const alias = (agent.alias || "").trim();
        if (!byAlias.has(alias)) byAlias.set(alias, agent);
      }
      return { byAlias, incomplete: isIncompleteRoster(roster), receivedAt: this.now() };
    });
    this.teamRosterRequest = request;
    try {
      const roster = await request;
      this.teamRosterCache = {
        roster,
        expiresAt: this.now() + TEAM_ROSTER_CACHE_TTL_MS
      };
      return roster;
    } catch (error) {
      this.teamRosterCache = {
        error,
        expiresAt: this.now() + this.jitteredTTL(
          TEAM_ROSTER_FAILURE_BACKOFF_MIN_MS,
          TEAM_ROSTER_FAILURE_BACKOFF_JITTER_MS
        )
      };
      throw error;
    } finally {
      if (this.teamRosterRequest === request) this.teamRosterRequest = void 0;
    }
  }
};
function teamRosterAliasReference(value, teamID, includeProjectedAddress) {
  const trimmed = value.trim();
  const configuredTeamID = teamID.trim();
  if (!trimmed || !configuredTeamID || trimmed.includes("~") || trimmed.startsWith("did:")) return void 0;
  if (!trimmed.includes("/")) return trimmed;
  const separator = trimmed.indexOf("/");
  if (separator <= 0 || trimmed.indexOf("/", separator + 1) !== -1) return void 0;
  const qualifier = trimmed.slice(0, separator).trim().toLowerCase();
  const alias = trimmed.slice(separator + 1).trim();
  if (!alias) return void 0;
  const namespace = configuredTeamID.split(":", 2)[1]?.trim().toLowerCase();
  if (qualifier !== configuredTeamID.toLowerCase() && (!includeProjectedAddress || qualifier !== namespace)) return void 0;
  return alias;
}
function claimsNoPermanentID(stableID) {
  return !!stableID && !stableID.startsWith("did:aw:");
}
function signsOnlyAName(signedName) {
  return !!signedName?.trim() && !signedName.includes("/");
}
function signedLabel(value) {
  const label = value.trim();
  if (label.startsWith("did:")) return { did: label, team: "", name: "" };
  const slash = label.indexOf("/");
  return { did: "", team: label.slice(0, Math.max(slash, 0)), name: label.slice(slash + 1) };
}
function isTimestampFresh(value) {
  const time = Date.parse(value);
  if (Number.isNaN(time)) return false;
  return Math.abs(Date.now() - time) <= ANNOUNCEMENT_MAX_AGE_MS;
}
function canonicalRotationJSON(oldDID, newDID, timestamp2) {
  return canonicalStringObject([
    ["new_did", newDID],
    ["old_did", oldDID],
    ["timestamp", timestamp2]
  ]);
}
function canonicalReplacementJSON(address, controllerDID, oldDID, newDID, timestamp2) {
  return canonicalStringObject([
    ["address", address],
    ["controller_did", controllerDID],
    ["new_did", newDID],
    ["old_did", oldDID],
    ["timestamp", timestamp2]
  ]);
}
function b64Decode3(value) {
  return decodeRawStdBase64(value);
}
function statusToCheck(status) {
  return status === "verified_legacy" ? "verified" : status;
}
function checkedAsVerified(status, check) {
  const result = check(statusToCheck(status));
  return status === "verified_legacy" && result.status === "verified" ? { ...result, status: "verified_legacy" } : result;
}

// packages/channel-core/src/channel.ts
var import_proper_lockfile3 = __toESM(require_proper_lockfile(), 1);
import { dirname as dirname3, join as join2 } from "node:path";
import { homedir } from "node:os";
import { statSync } from "node:fs";
import { appendFile, mkdir as mkdir2, open as open2, readFile as readFile5, rename as rename2, rm as rm2 } from "node:fs/promises";

// packages/channel-core/src/set_aside.ts
import { createHash as createHash5 } from "node:crypto";
var ROUND_MS = 1e4;
var ROUND_SENDERS = 16;
var ROUND_TIME_MS = 1e4;
var ROUND_PAGES = 4;
var WAITING_DELAYS_MS = [1e4, 10 * 6e4];
var REFUSED_DELAYS_MS = [30 * 6e4, 6 * 60 * 6e4];
var TOLD_AGAIN_MS = 60 * 6e4;
var HELD_MAX = 1e3;
var HELD_OF_ONE_SENDER_MAX = 100;
function senderKey(row) {
  return createHash5("sha256").update(JSON.stringify([row.from_did ?? "", row.from_stable_id ?? "", row.from_address ?? ""])).digest("hex").slice(0, 24);
}
var SetAside = class {
  constructor(options) {
    this.options = options;
    this.now = options.now ?? Date.now;
    for (const key of options.record.heldKeys()) {
      const message = parseKey(key);
      if (message) this.put(message);
      else options.record.release(key);
    }
  }
  options;
  senders = /* @__PURE__ */ new Map();
  told = { waiting: { some: false, at: -Infinity }, refused: { some: false, at: -Infinity } };
  now;
  /** Some of what waits has no place here; it is only unread at the service. */
  beyond = false;
  /** Changes of the record, and how many of them are on disk. */
  changes = 0;
  saved = 0;
  trying;
  /** Whether anything waits. */
  get size() {
    return [...this.senders.values()].reduce((sum, { messages, more }) => sum + messages.size + (more ? 1 : 0), 0);
  }
  /** Durable when it returns: only then may the event count as applied. */
  async add(message) {
    const tried = this.trying?.message;
    if (tried && (messageKey(tried) === messageKey(message) || tried.messageID === "" && tried.kind === message.kind && tried.conversationID === message.conversationID && tried.sender === message.sender)) this.trying.heldAgain = true;
    if (this.put(message)) this.changes += 1;
    await this.save();
  }
  /** The agent is told, and some of what waits is tried again. */
  async round() {
    await this.tell();
    const started = this.now(), inTime = () => this.now() - started < ROUND_TIME_MS;
    const due = [...this.senders.values()].filter((sender) => sender.due <= started).sort((a, b) => a.tried - b.tried).slice(0, ROUND_SENDERS);
    let changed = false;
    try {
      for (const sender of due) {
        if (!inTime()) break;
        sender.tried = this.now();
        while (inTime()) {
          if (sender.messages.size === 0 && sender.more) await this.refill(sender);
          const [id, message] = sender.messages.entries().next().value ?? [];
          if (!id || !message) break;
          this.trying = { message, heldAgain: false };
          const tried = await this.options.attempt(message);
          const heldAgain = this.trying.heldAgain || !tried;
          const still = sender.messages.get(id);
          changed = true;
          if (heldAgain) {
            if (still) {
              sender.messages.delete(id);
              sender.messages.set(id, still);
              sender.delay = Math.min(sender.delay * 2, delays(sender)[1]);
              this.options.record.hold(recordKey(still));
            }
            sender.due = this.now() + sender.delay;
            break;
          }
          sender.messages.delete(id);
          this.options.record.release(recordKey(still ?? message));
          sender.delay = delays(sender)[0];
          sender.due = this.now();
        }
        if (sender.messages.size > 0) continue;
        if (sender.more) sender.tried = 0;
        else this.senders.delete(groupKey(sender));
      }
    } catch (error) {
      this.options.log(`aweb: messages that wait are tried again later: ${error instanceof Error ? error.message : String(error)}`);
    } finally {
      this.trying = void 0;
      this.count();
      if (changed) this.changes += 1;
      await this.save();
    }
  }
  async save() {
    const { changes } = this;
    if (this.saved >= changes) return;
    await this.options.record.save();
    this.saved = Math.max(this.saved, changes);
  }
  /** Rounds, until the signal ends them. */
  async run(signal, everyMs = ROUND_MS) {
    while (!signal.aborted) {
      await new Promise((resolve2) => {
        const done = () => {
          clearTimeout(timer);
          signal.removeEventListener("abort", done);
          resolve2();
        };
        const timer = setTimeout(done, everyMs);
        signal.addEventListener("abort", done, { once: true });
      });
      if (signal.aborted) return;
      try {
        await this.round();
      } catch (error) {
        this.options.log(`aweb: messages that wait: ${error instanceof Error ? error.message : String(error)}`);
      }
    }
  }
  put(message) {
    const id = messageKey(message);
    if (this.senders.get(groupKey({ key: message.sender, refused: message.refused }))?.messages.has(id)) return false;
    const other = this.senders.get(groupKey({ key: message.sender, refused: !message.refused })), before = other?.messages.get(id);
    if (other && before) {
      other.messages.delete(id);
      this.options.record.release(recordKey(before));
    }
    const sender = this.group(message);
    if (!sender) {
      this.beyond = true;
      return !!before;
    }
    if (message.kind === "mail" && message.messageID === "") return this.markMore(sender);
    if (message.messageID !== "" && (sender.messages.size >= HELD_OF_ONE_SENDER_MAX || this.size >= HELD_MAX && !this.makeRoom())) return this.instead(message, sender) || !!before;
    sender.messages.set(id, message);
    this.options.record.hold(recordKey(message));
    return true;
  }
  /** Those of the message's sender and kind; undefined when there is no room for more. */
  group(message) {
    const key = groupKey({ key: message.sender, refused: message.refused }), there = this.senders.get(key);
    if (there || this.size >= HELD_MAX && !this.makeRoom()) return there;
    const [delay] = delays(message);
    const sender = { messages: /* @__PURE__ */ new Map(), more: false, key: message.sender, refused: message.refused, delay, due: this.now() + delay, tried: 0 };
    this.senders.set(key, sender);
    return sender;
  }
  /** What stands for a message that has no place of its own. False when nothing new does. */
  instead(message, sender) {
    if (message.kind === "mail" && !message.refused) return this.markMore(sender);
    if (message.kind === "chat") {
      const mark = { ...message, messageID: "" };
      if (sender.messages.has(messageKey(mark))) return false;
      sender.messages.set(messageKey(mark), mark);
      this.options.record.hold(recordKey(mark));
      return true;
    }
    this.beyond = true;
    return false;
  }
  markMore(sender) {
    sender.cursor = void 0;
    if (sender.more) return false;
    sender.more = true;
    this.options.record.hold(moreKey(sender.key));
    return true;
  }
  makeRoom() {
    const [most] = [...this.senders.values()].sort((a, b) => b.messages.size - a.messages.size);
    const last = most && most.messages.size > 1 ? [...most.messages.values()].filter(({ messageID }) => messageID !== "").at(-1) : void 0;
    if (last) {
      most.messages.delete(messageKey(last));
      this.options.record.release(recordKey(last));
      this.instead(last, most);
      return true;
    }
    const refused = [...this.senders].find(([, sender]) => sender.refused);
    if (!refused) return false;
    this.beyond = true;
    for (const message of refused[1].messages.values()) this.options.record.release(recordKey(message));
    return this.senders.delete(refused[0]);
  }
  /**
   * More of a sender who came out, from the unread mail. Others' mail may lie
   * before it, so the next round reads on, and only its end says that there is no more.
   */
  async refill(sender) {
    for (let page = 0; page < ROUND_PAGES; page += 1) {
      const { messages, next } = await this.options.unread(sender.cursor);
      for (const message of messages) {
        if (message.sender !== sender.key) continue;
        if (sender.messages.size >= HELD_OF_ONE_SENDER_MAX) return this.save();
        sender.messages.set(messageKey(message), message);
        this.options.record.hold(recordKey(message));
        this.changes += 1;
      }
      sender.cursor = next;
      if (next) continue;
      sender.more = false;
      this.options.record.release(moreKey(sender.key));
      this.changes += 1;
      break;
    }
    await this.save();
  }
  count() {
    const count = { waiting: 0, refused: 0 }, kinds = /* @__PURE__ */ new Map();
    if (this.senders.size === 0) this.beyond = false;
    let more = this.beyond;
    for (const sender of this.senders.values()) {
      more ||= sender.more;
      for (const { refused, kind, messageID } of sender.messages.values()) {
        if (messageID === "") {
          more = true;
          continue;
        }
        count[refused ? "refused" : "waiting"] += 1;
        kinds.set(kind, (kinds.get(kind) ?? 0) + 1);
      }
    }
    for (const kind of ["waiting", "refused"]) if (count[kind] === 0) this.told[kind].some = false;
    return { count, kinds, more };
  }
  async tell() {
    const { count, kinds, more } = this.count();
    if (!["waiting", "refused"].some((kind) => count[kind] > 0 && !this.told[kind].some && this.now() - this.told[kind].at >= TOLD_AGAIN_MS)) return;
    const parts = [
      ...count.waiting ? [`${count.waiting} whose sender cannot be checked now (tried again by itself)`] : [],
      ...count.refused ? [`${count.refused} refused (the sender is contradicted, or the text cannot be opened)`] : []
    ];
    const { command, readsRoom } = this.options, rooms = kinds.get("room");
    const list = [...kinds.has("mail") ? [command("mail inbox")] : [], ...kinds.has("chat") ? [command("chat pending")] : [], ...rooms && readsRoom ? [command("room read")] : []];
    try {
      await this.options.tell(`[aweb] Messages wait that were not shown: ${parts.join(", ")}${more ? ", and more than are counted here" : ""}${rooms ? `; ${rooms} of them in the team room` : ""}.${list.length ? ` To list them: ${list.join(" ; ")}` : ""}`);
    } catch {
      return;
    }
    for (const kind of ["waiting", "refused"]) if (count[kind] > 0) this.told[kind] = { some: true, at: this.now() };
  }
};
function delays({ refused }) {
  return refused ? REFUSED_DELAYS_MS : WAITING_DELAYS_MS;
}
function groupKey({ key, refused }) {
  return `${key} ${refused}`;
}
function messageKey({ kind, conversationID, messageID }) {
  return JSON.stringify([kind, conversationID, messageID]);
}
function recordKey({ kind, conversationID, messageID, sender, refused }) {
  return JSON.stringify([kind, conversationID, messageID, sender, refused]);
}
function moreKey(sender) {
  return recordKey({ kind: "mail", conversationID: "", messageID: "", sender, refused: false });
}
function parseKey(key) {
  try {
    const [kind, conversationID, messageID, sender, refused] = JSON.parse(key);
    if (kind !== "mail" && kind !== "chat" && kind !== "room" || typeof conversationID !== "string" || typeof messageID !== "string" || typeof sender !== "string" || typeof refused !== "boolean") return void 0;
    return { kind, conversationID, messageID, sender, refused };
  } catch {
    return void 0;
  }
}

// packages/channel-core/src/message_presentation.ts
import { isIP as isIP2 } from "node:net";
var aliasPattern = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
var noticeIDPattern = /^(?:[0-9a-f]{32}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/i;
var TEAM_NOT_KNOWN = " (team not known)";
function claimedSenderIdentifier(raw) {
  const sender = raw?.trim() ?? "";
  if (sender.endsWith(TEAM_NOT_KNOWN)) {
    const name = sender.slice(0, -TEAM_NOT_KNOWN.length);
    return !name.includes("/") && claimedSenderIdentifier(name) ? sender : void 0;
  }
  if (aliasPattern.test(sender)) return sender;
  const of = sender.indexOf(":");
  if (of > 0 && !sender.startsWith("did:") && aliasPattern.test(sender.slice(0, of))) {
    const address = claimedSenderIdentifier(sender.slice(of + 1));
    return address?.includes("/") && !address.includes(":") ? `${sender.slice(0, of)}:${address}` : void 0;
  }
  if (sender.startsWith("did:key:") && sender.length <= 56 && isCanonicalDidKey(sender)) return sender;
  if (sender.startsWith("did:aw:") && sender.length <= 35 && isCanonicalDidAw(sender)) return sender;
  const [rawDomain, alias, extra] = sender.split("/", 3);
  const domain = rawDomain.toLowerCase().replace(/\.$/, "");
  if (extra === void 0 && alias && aliasPattern.test(alias) && !isIP2(domain) && isCanonicalDomain(domain)) {
    return `${domain}/${alias}`;
  }
  return void 0;
}
function validatedNoticeID(value) {
  return value && value === value.trim() && noticeIDPattern.test(value) ? value : void 0;
}
function messageTrustMetadata({ status, subject, responsibility }) {
  if (!isTrustedVerificationStatus(status)) return { trust_status: status || "unknown", verified: "false" };
  if (idRequestDisposition(responsibility, subject, true).ordinary === "refuse") {
    if (isUnavailableIdEvidence(responsibility.reason)) {
      return { trust_status: "unverified", verified: "false", responsibility_status: "responsibility_unavailable" };
    }
    status = "failed";
  }
  const verified = isTrustedVerificationStatus(status);
  return {
    trust_status: status || "unknown",
    verified: String(verified),
    // Who sent it, to compare: `from` is for showing only. An unverified sender's ID is only a claim.
    ...verified && subject.id ? { sender_id: subject.id } : {},
    responsibility: JSON.stringify(responsibility)
  };
}
function withheldStatus(status) {
  return isKnownVerificationStatus(status) ? status : "unrecognized_status";
}
function taughtCommand(client = "aw", quotedHome) {
  return (words) => `${client} ${words}${quotedHome ? ` --identity-home ${quotedHome}` : ""}`;
}
function withheldMessageNotice(awakening, command = taughtCommand()) {
  const { kind, meta } = awakening;
  if (kind !== "mail" && kind !== "chat" || !withholdsMessageContent(meta.trust_status)) return void 0;
  const sender = claimedSenderIdentifier(meta.from);
  const messageID = validatedNoticeID(meta.message_id);
  const sessionID = validatedNoticeID(meta.session_id);
  const inspect = kind === "mail" ? messageID ? `mail show --message-id ${messageID}` : "mail inbox" : sessionID ? `chat history --session-id ${sessionID}${messageID ? ` --message-id ${messageID}` : ""}` : "chat pending";
  return `Withheld ${kind}${sender ? ` from claimed sender "${sender}"` : ""}: ${withheldStatus(meta.trust_status)}. Body and subject were not delivered. To read it deliberately, use ${command(inspect)}. Verify the sender independently before reading or acting on this message.`;
}
function presentMessageAwakening(awakening) {
  const { kind, meta: raw } = awakening;
  if (kind !== "mail" && kind !== "chat") return awakening;
  const undecryptable = raw.decrypted === "false";
  const content = undecryptable ? "The message could not be decrypted. Check the receiving identity's encryption setup and fetch the message explicitly." : withheldMessageNotice(awakening);
  if (content === void 0) return awakening;
  const meta = { type: kind, content_withheld: "true" };
  if (undecryptable) {
    meta.encrypted = "true";
    meta.decrypted = "false";
    meta.decrypt_error = "decryption_failed";
  } else {
    meta.trust_status = withheldStatus(raw.trust_status);
    meta.verified = "false";
    if (raw.encrypted === "true") Object.assign(meta, { encrypted: "true", decrypted: "true" });
  }
  const sender = claimedSenderIdentifier(raw.from);
  if (sender) meta.from = sender;
  for (const field of ["message_id", "session_id", "conversation_id"]) {
    const id = validatedNoticeID(raw[field]);
    if (id) meta[field] = id;
  }
  return { ...awakening, content, meta };
}

// packages/channel-core/src/local_aw.ts
import { execFile, spawn } from "node:child_process";
import { promisify } from "node:util";
var execFileAsync = promisify(execFile);
var LOCAL_AW_TIMEOUT_MS = 6e4;
var PinStoreCASConflictError = class extends Error {
  constructor(message) {
    super(message);
    this.name = "PinStoreCASConflictError";
  }
};
function createLocalAWPinStoreWriter(options = {}) {
  const awCommand = options.awCommand || process.env.AW_BIN || "aw";
  return {
    async compareAndSet(path, expectedYAML, desiredYAML) {
      await execFileWithInput(
        awCommand,
        ["id", "pin-store", "compare-and-set", "--path", path],
        `${JSON.stringify({ expected_yaml: expectedYAML, desired_yaml: desiredYAML })}
`,
        options.workdir || process.cwd()
      );
    }
  };
}
function createLocalAWDecryptProvider(options) {
  const awCommand = options.awCommand || process.env.AW_BIN || "aw";
  const identityArgs = options.identityHome?.trim() ? ["--identity-home", options.identityHome.trim()] : [];
  const teamArgs = options.teamID?.trim() ? ["--team", options.teamID.trim()] : [];
  const execOptions = { cwd: options.workdir, timeout: LOCAL_AW_TIMEOUT_MS, maxBuffer: 1024 * 1024 };
  return {
    async mailMessage(messageID) {
      const id = messageID.trim();
      if (!id) return null;
      const { stdout } = await execFileAsync(
        awCommand,
        [...identityArgs, ...teamArgs, "mail", "show", "--message-id", id, "--json"],
        execOptions
      );
      const payload = parseJSONOutput(stdout);
      const message = (payload.messages || []).find((msg) => msg.message_id === id);
      return message ? { ...decryptionProof(message), subject: message.subject, body: message.body } : null;
    },
    async chatMessage(sessionID, messageID) {
      const session = sessionID.trim();
      const id = messageID.trim();
      if (!session || !id) return null;
      const { stdout } = await execFileAsync(
        awCommand,
        [...identityArgs, ...teamArgs, "chat", "history", "--session-id", session, "--message-id", id, "--limit", "1", "--json"],
        execOptions
      );
      const payload = parseJSONOutput(stdout);
      const message = (payload.messages || []).find((msg) => msg.message_id === id);
      return message ? { ...decryptionProof(message), conversation_id: payload.session_id, body: message.body } : null;
    }
  };
}
function createLocalAWStandingSource(options) {
  const awCommand = options.awCommand || process.env.AW_BIN || "aw";
  const identityArgs = options.identityHome?.trim() ? ["--identity-home", options.identityHome.trim()] : [];
  const teamArgs = options.teamID?.trim() ? ["--team", options.teamID.trim()] : [];
  let kept = [];
  let usableUntil = 0;
  let reading;
  const read = async (renew) => {
    const { stdout } = await execFileAsync(
      awCommand,
      [...identityArgs, ...teamArgs, "channel", "standing", ...renew ? ["--renew"] : []],
      { cwd: options.workdir, timeout: LOCAL_AW_TIMEOUT_MS, maxBuffer: 1024 * 1024 }
    );
    const { statements } = parseJSONOutput(stdout);
    const expiry = Math.min(...(statements ?? []).map((statement) => Date.parse(statement.expires_at ?? "")));
    if (!statements?.length || !Number.isFinite(expiry)) throw new Error("aweb gave no member standing statement");
    usableUntil = expiry - 6e4;
    return kept = statements;
  };
  return {
    statements(renew) {
      if (!renew && Date.now() < usableUntil) return Promise.resolve(kept);
      return reading ??= read(renew).finally(() => {
        reading = void 0;
      });
    }
  };
}
function execFileWithInput(command, args, input, cwd) {
  return new Promise((resolve2, reject) => {
    const child = spawn(command, args, { cwd, stdio: ["pipe", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    let settled = false;
    let timer;
    const finish = (error) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (error) reject(error);
      else resolve2();
    };
    const appendBounded = (current, chunk) => {
      const next = current + chunk.toString("utf-8");
      return next.length > 1024 * 1024 ? next.slice(-(1024 * 1024)) : next;
    };
    child.stdout.on("data", (chunk) => {
      stdout = appendBounded(stdout, chunk);
    });
    child.stderr.on("data", (chunk) => {
      stderr = appendBounded(stderr, chunk);
    });
    child.on("error", (error) => finish(new Error(`cannot execute aw pin-store writer: ${error.message}`)));
    child.on("close", (code, signal) => {
      if (code === 0) {
        finish();
        return;
      }
      const detail = stderr.trim() || stdout.trim() || `exit ${code ?? signal ?? "unknown"}`;
      if (detail.includes("trust pin store changed since it was read; refusing stale mutation")) {
        finish(new PinStoreCASConflictError(`aw refused pin-store mutation: ${detail}`));
        return;
      }
      finish(new Error(`aw refused pin-store mutation: ${detail}`));
    });
    child.stdin.on("error", (error) => finish(new Error(`cannot send pin-store mutation to aw: ${error.message}`)));
    child.stdin.end(input, "utf-8");
    timer = setTimeout(() => {
      child.kill();
      finish(new Error("aw pin-store mutation timed out"));
    }, 15e3);
  });
}
function parseJSONOutput(stdout) {
  const trimmed = stdout.trim();
  if (!trimmed) throw new Error("aw returned empty JSON output");
  const start = trimmed.indexOf("{");
  if (start < 0) throw new Error("aw JSON output did not contain an object");
  return JSON.parse(trimmed.slice(start));
}
function decryptionProof(message) {
  return {
    message_id: message.message_id,
    conversation_id: message.conversation_id,
    from_did: message.from_did,
    from_stable_id: message.from_stable_id,
    from_address: message.from_address,
    to_did: message.to_did,
    to_stable_id: message.to_stable_id,
    encrypted_envelope: message.encrypted_envelope,
    verification_status: message.verification_status
  };
}

// packages/channel-core/src/channel.ts
var DEFAULT_PIN_STORE_PATH = join2(homedir(), ".config", "aw", "known_agents.yaml");
var DEFAULT_DELIVERY_STORE_PATH = join2(homedir(), ".config", "aw", "channel-delivered-ids.json");
var DEFAULT_UNDELIVERED_LOG_PATH = join2(homedir(), ".config", "aw", "channel-undelivered.jsonl");
var MAX_DISPATCHED_IDS = 2e3;
var MAX_DELIVERED_IDS = 5e3;
var DELIVERED_IDS_TTL_MS = 24 * 60 * 60 * 1e3;
var HELD_PREFIX = "held:";
var HELD_TTL_MS = 30 * DELIVERED_IDS_TTL_MS;
var MAIL_FETCH_LIMIT = 200;
var CHAT_FETCH_LIMIT = 2e3;
var UNREAD_PAGE = 50;
var PIN_STORE_CAS_MAX_ATTEMPTS = 3;
var APP_EVENT_SUMMARY_SEPARATOR = " \u2014 ";
var MAX_APP_EVENT_VALUE_LENGTH = 160;
var MAX_APP_EVENT_PAYLOAD_LENGTH = 500;
var READ_AHEAD_MAX = 16;
var READ_AHEAD_MAX_AGE_MS = 3e4;
var LANE_RETRY_DELAYS_MS = [100, 250, 500];
var FETCH_RETRY_DELAYS_MS = [2e3, 5e3, 15e3, 3e4];
var FETCH_RETRY_AFTER_MAX_MS = 6e4;
async function readPins(path) {
  try {
    return await readFile5(path, "utf-8");
  } catch (error) {
    if (error?.code === "ENOENT") return void 0;
    throw new Error(
      `cannot read trust pin store at ${path} (${error?.code ?? "read error"}); refusing to go on without the trust database`
    );
  }
}
async function loadPinStore(path = DEFAULT_PIN_STORE_PATH) {
  const content = await readPins(path);
  if (content === void 0) return new PinStore();
  try {
    return PinStore.fromYAML(content);
  } catch (error) {
    throw new Error(
      `trust pin store at ${path} is corrupt: ${error.message}; refusing to start (the existing file is left unchanged \u2014 repair or remove it)`
    );
  }
}
async function loadSessionPinStore(onError, load2 = loadPinStore) {
  try {
    return await load2();
  } catch (error) {
    onError(error instanceof Error ? error.message : String(error));
    return void 0;
  }
}
function isExpired(key, at, now) {
  return now - at > (key.startsWith(HELD_PREFIX) ? HELD_TTL_MS : DELIVERED_IDS_TTL_MS);
}
var DeliveryStore = class _DeliveryStore {
  constructor(path, entries) {
    this.path = path;
    this.entries = entries;
  }
  path;
  entries;
  /** What a save must not take over again from the file. */
  released = /* @__PURE__ */ new Set();
  static async load(path = DEFAULT_DELIVERY_STORE_PATH) {
    return new _DeliveryStore(path, await _DeliveryStore.readEntries(path));
  }
  // Read the on-disk marks, dropping expired ones. Only an absent file is a
  // fresh empty store; unreadable or malformed state must remain visible so a
  // later save cannot silently overwrite every durable delivery mark.
  static async readEntries(path) {
    let content;
    try {
      content = await readFile5(path, "utf-8");
    } catch (error) {
      const code = error.code;
      if (code === "ENOENT") return /* @__PURE__ */ new Map();
      return _DeliveryStore.quarantine(path, `cannot read it (${code ?? "read error"})`, error);
    }
    let raw;
    try {
      raw = JSON.parse(content);
    } catch (error) {
      return _DeliveryStore.quarantine(path, `its JSON is malformed: ${error.message}`, error);
    }
    if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
      return _DeliveryStore.quarantine(path, "it does not contain a JSON object");
    }
    const entries = /* @__PURE__ */ new Map();
    const now = Date.now();
    for (const [key, value] of Object.entries(raw)) {
      let timestamp2;
      if (typeof value === "number") timestamp2 = value;
      else if (typeof value === "string") timestamp2 = Date.parse(value);
      else timestamp2 = Number.NaN;
      if (!Number.isFinite(timestamp2)) {
        return _DeliveryStore.quarantine(path, `mark ${JSON.stringify(key)} has an invalid timestamp`);
      }
      if (!isExpired(key, timestamp2, now)) entries.set(key, timestamp2);
    }
    return entries;
  }
  static async quarantine(path, reason, cause) {
    const quarantinePath = `${path}.corrupt-${Date.now()}-${process.pid}-${_DeliveryStore.quarantineCounter += 1}`;
    try {
      await rename2(path, quarantinePath);
    } catch (error) {
      if (error.code === "ENOENT") {
        throw new Error(
          `delivery store at ${path} was quarantined concurrently after detection (${reason}); retry the operation`,
          { cause: cause ?? error }
        );
      }
      throw new Error(
        `delivery store at ${path} is corrupt (${reason}) and could not be quarantined (${error.code ?? "rename error"}); refusing to overwrite it`,
        { cause: cause ?? error }
      );
    }
    throw new Error(
      `delivery store at ${path} was quarantined at ${quarantinePath} because ${reason}; retry the operation to start a fresh store`,
      { cause }
    );
  }
  has(key) {
    this.prune();
    return this.entries.has(key);
  }
  mark(key) {
    this.entries.set(key, Date.now());
    this.prune();
  }
  unmark(key) {
    this.entries.delete(key);
  }
  /** The messages that are set aside, for after a restart. */
  heldKeys() {
    this.prune();
    return [...this.entries.keys()].filter((key) => key.startsWith(HELD_PREFIX)).map((key) => key.slice(HELD_PREFIX.length));
  }
  hold(key) {
    this.released.delete(HELD_PREFIX + key);
    this.mark(HELD_PREFIX + key);
  }
  release(key) {
    this.unmark(HELD_PREFIX + key);
    this.released.add(HELD_PREFIX + key);
  }
  // Persist marks with an atomic, merge-on-save read-modify-write. A plain
  // overwrite would clobber marks another writer added since we loaded — making
  // delivered messages look undelivered and replay on reconnect (default-aajy).
  // The complete transaction must be cross-process exclusive: readback retries
  // can each observe success before a later rename silently replaces it.
  async save() {
    await mkdir2(dirname3(this.path), { recursive: true, mode: 448 });
    let compromised;
    const release = await (0, import_proper_lockfile3.lock)(this.path, {
      realpath: false,
      stale: 3e4,
      update: 1e4,
      retries: {
        retries: 200,
        factor: 1,
        minTimeout: 25,
        maxTimeout: 25,
        randomize: true
      },
      onCompromised: (error) => {
        compromised = error;
      }
    });
    try {
      const merged = await _DeliveryStore.readEntries(this.path);
      for (const [key, value] of this.entries) {
        const existing = merged.get(key);
        if (existing === void 0 || value > existing) merged.set(key, value);
      }
      const released = [...this.released];
      for (const key of released) merged.delete(key);
      this.entries = merged;
      this.prune();
      await this.writeAtomic();
      if (compromised) throw compromised;
      for (const key of released) this.released.delete(key);
    } finally {
      if (!compromised) await release();
    }
  }
  async writeAtomic() {
    const payload = Object.fromEntries(
      [...this.entries.entries()].map(([key, value]) => [key, new Date(value).toISOString()])
    );
    const data = `${JSON.stringify(payload, null, 2)}
`;
    const tmp = `${this.path}.tmp-${process.pid}-${Date.now()}-${_DeliveryStore.tmpCounter += 1}`;
    const file = await open2(tmp, "wx", 384);
    try {
      await file.writeFile(data, "utf-8");
      await file.sync();
    } catch (error) {
      await file.close().catch(() => {
      });
      await rm2(tmp, { force: true }).catch(() => {
      });
      throw error;
    }
    await file.close();
    await rename2(tmp, this.path);
  }
  static tmpCounter = 0;
  static quarantineCounter = 0;
  prune() {
    const now = Date.now();
    for (const [key, value] of this.entries) {
      if (isExpired(key, value, now)) this.entries.delete(key);
    }
    const delivered = [...this.entries].filter(([key]) => !key.startsWith(HELD_PREFIX));
    if (delivered.length <= MAX_DELIVERED_IDS) return;
    for (const [key] of delivered.sort((a, b) => a[1] - b[1]).slice(0, delivered.length - MAX_DELIVERED_IDS)) {
      this.entries.delete(key);
    }
  }
};
var UndeliveredLog = class {
  constructor(path) {
    this.path = path;
  }
  path;
  async record(entry) {
    const line = JSON.stringify({
      message_id: entry.messageID,
      from: entry.from,
      reason: entry.reason,
      at: (/* @__PURE__ */ new Date()).toISOString()
    });
    await mkdir2(dirname3(this.path), { recursive: true });
    await appendFile(this.path, `${line}
`, { encoding: "utf-8", mode: 384 });
  }
};
function resolveRegistryFallbackURL(identityRegistryURL = "") {
  const envRegistryURL = (process.env.AWID_REGISTRY_URL || "").trim();
  if (envRegistryURL) {
    if (envRegistryURL.toLowerCase() === "local") {
      throw new Error("AWID_REGISTRY_URL=local is not supported; set AWID_REGISTRY_URL=https://api.awid.ai");
    }
    return envRegistryURL;
  }
  const configuredRegistryURL = identityRegistryURL.trim();
  return configuredRegistryURL || void 0;
}
function createRegistryResolver(config, resolveTxt3) {
  return new RegistryResolver(fetch, resolveTxt3, void 0, {
    fallbackRegistryURL: resolveRegistryFallbackURL(config.registryURL),
    identityAddress: config.address,
    teamID: config.teamID,
    teamRegistryURL: resolveRegistryFallbackURL(config.teamRegistryURL),
    defaultRegistryURL: config.defaultRegistryURL
  });
}
function createChannelClient(config, standing) {
  const client = new APIClient(config.baseURL, {
    did: config.did,
    stableID: config.stableID,
    signingKey: config.signingKey,
    teamID: config.teamID,
    teamCertificateHeader: config.teamCertificateHeader,
    authMode: config.authMode,
    grantID: config.grantID
  }, standing);
  if (config.authMode !== "grant" && !client.hasTeamCertificateAuth(config.teamID)) {
    throw new Error(`selected active team ${config.teamID} is missing certificate signing authentication`);
  }
  return client;
}
function createChannelCredentialReload(options) {
  return async (signal) => {
    const renewed = await options.load();
    signal.throwIfAborted();
    if ((renewed.identityHome || "") !== (options.config.identityHome || "")) {
      throw new Error("the credentials read again come from another identity home");
    }
    options.client.renewCredentialsFrom(createChannelClient(renewed));
    options.self.did = renewed.did;
    options.trust.renewSelfDID(renewed.did);
    options.receipt?.renewDID(renewed.did);
  };
}
function eventStreamRefusedAwakening(state) {
  const nextAttemptAt = state.nextAttemptAt ?? Date.now();
  return {
    kind: "channel",
    content: `The aweb server refused this channel's event stream (${state.cause}). Mail and chat will not arrive until the stream is accepted again. The next attempt is at ${localClockTime(nextAttemptAt)}.`,
    deliveryIntent: "wake",
    meta: {
      type: "channel",
      notice: "event_stream_refused",
      cause: state.cause || "",
      next_attempt_at: new Date(nextAttemptAt).toISOString()
    }
  };
}
function emitTrace(options, stage, event, lane) {
  if (!options.onTrace) return;
  const entry = {
    ts: (/* @__PURE__ */ new Date()).toISOString(),
    component: "aweb-channel-core",
    stage,
    event_type: event.type
  };
  if (lane) entry.lane = lane;
  if (event.message_id) entry.message_id = event.message_id;
  if (event.conversation_id) entry.conversation_id = event.conversation_id;
  if (event.session_id) entry.session_id = event.session_id;
  try {
    options.onTrace(entry);
  } catch {
  }
}
function eventForMessage(event, messageID, conversationID) {
  return {
    ...event,
    message_id: messageID,
    conversation_id: conversationID || event.conversation_id
  };
}
async function startChannelLoop(options) {
  const dispatched = /* @__PURE__ */ new Set();
  const deliveryStorePath = options.deliveryStorePath || (options.workdir ? join2(options.workdir, ".aw", "channel-delivered-ids.json") : DEFAULT_DELIVERY_STORE_PATH);
  const deliveryStore = options.deliveryStore || await DeliveryStore.load(deliveryStorePath);
  const log = options.log || (() => {
  });
  const presentation = options.cursorPresentation;
  const cursor = presentation ? new EventCursor(
    deliveryStorePath,
    () => options.client.eventCursorScope(presentation),
    log
  ) : void 0;
  const undeliveredLogPath = options.undeliveredLogPath || (options.workdir ? join2(options.workdir, ".aw", "channel-undelivered.jsonl") : DEFAULT_UNDELIVERED_LOG_PATH);
  const undeliveredLog = options.undeliveredLog || new UndeliveredLog(undeliveredLogPath);
  const localDecrypt = options.localDecrypt || (options.workdir ? createLocalAWDecryptProvider({
    workdir: options.workdir,
    awCommand: options.awCommand,
    teamID: options.teamID
  }) : void 0);
  const reportStreamState = options.onStreamState || ((state) => {
    if (state.state !== "connected") (options.log || console.error)(formatEventStreamState(state));
  });
  await consumeAgentEvents(
    // Retain the undelivered log: dropping it silently loses failure evidence (aweb-aayl).
    { ...options, deliveryStore, undeliveredLog, localDecrypt },
    dispatched,
    streamAgentEvents(
      options.client,
      options.signal,
      (state) => {
        reportStreamState(state);
        if (state.state !== "refused" || !state.startsEpisode) return;
        Promise.resolve().then(() => options.onAwakening(eventStreamRefusedAwakening(state))).catch((error) => {
          const detail = error instanceof Error ? error.message : String(error);
          (options.log || console.error)(`aweb: could not present the refused event stream to the agent: ${detail}`);
        });
      },
      (event) => emitTrace(options, "frame_parsed", event, eventDispatchLane(event)),
      options.streamObserver,
      { reloadCredentials: options.reloadCredentials, cursor }
    ),
    log,
    cursor
  );
}
async function consumeAgentEvents(options, dispatched, events, log = () => {
}, receipts) {
  const lanes = /* @__PURE__ */ new Map();
  const pending = /* @__PURE__ */ new Set();
  const over = new AbortController();
  const asideOptions = options.setAside && setMessagesAside(options, dispatched, log);
  const asideRuns = asideOptions?.aside.run(options.signal ? AbortSignal.any([options.signal, over.signal]) : over.signal, options.setAside?.everyMs ?? ROUND_MS);
  const laneOptions = asideOptions?.options ?? options;
  for await (const event of events) {
    const lane = eventDispatchLane(event);
    const streamEnd = receipts?.streamEnd;
    emitTrace(options, "event_enqueued", event, lane);
    announceMailEvent(options, dispatched, event);
    const before = lane ? lanes.get(lane) ?? [] : [];
    const turn = (before.at(-1) ?? Promise.resolve()).then(() => emitTrace(options, "lane_job_started", event, lane));
    const room = before.length < READ_AHEAD_MAX ? Promise.resolve() : before[before.length - READ_AHEAD_MAX];
    const job = room.then(async () => {
      const applied = await dispatchAgentEventWithRetry(laneOptions, dispatched, event, log, turn, streamEnd);
      pruneDispatched(dispatched);
      emitTrace(options, "lane_job_completed", event, lane);
      return applied;
    }).catch(async (error) => {
      await turn;
      emitTrace(options, "lane_job_failed", event, lane);
      if (error instanceof RetryableAwakeningError && (event.type === "mail_message" || event.type === "chat_message" || event.type === "room_post") && !options.signal?.aborted) {
        emitTrace(options, "delivery_retry_exhausted", event, lane);
      }
      const detail = error instanceof Error ? error.message : String(error);
      log(`aweb: could not process an incoming event: ${detail}; it remains pending`);
      return false;
    });
    receipts?.track(job, event);
    pending.add(job);
    if (lane) lanes.set(lane, [...before, job].slice(-READ_AHEAD_MAX));
    void job.finally(() => {
      pending.delete(job);
      if (lane && lanes.get(lane)?.at(-1) === job) lanes.delete(lane);
    });
  }
  await Promise.all([...pending]);
  over.abort();
  await asideRuns;
  await receipts?.flush?.();
}
function setMessagesAside(options, dispatched, log) {
  const { deliveryStore } = options;
  if (!deliveryStore) throw new Error("messages can only be set aside with a delivery store");
  const busy = /* @__PURE__ */ new Set();
  const aside = new SetAside({
    record: deliveryStore,
    command: options.setAside.command,
    readsRoom: options.roomReader !== "",
    now: options.setAside.now,
    log,
    async attempt({ kind, conversationID, messageID, sender }) {
      const again = { busy: false, sender };
      const event = kind === "mail" ? { type: "mail_message", message_id: messageID, ...conversationID ? { conversation_id: conversationID } : {} } : kind === "room" ? { type: "room_post", message_id: messageID, room_id: conversationID, team_id: options.teamID } : { type: "chat_message", ...messageID ? { message_id: messageID } : {}, session_id: conversationID, conversation_id: conversationID };
      await applyAgentEvent({ ...options, aside: { hold: (message) => aside.add(message), busy, again } }, dispatched, event, log, Promise.resolve(), false);
      return !again.busy;
    },
    async unread(cursor) {
      const page = await fetchUnreadPage(options.client, UNREAD_PAGE, cursor, log, options.self, options.signal);
      return { next: page.next, messages: page.messages.filter((msg) => !dispatched.has(dispatchKey("mail", msg.conversation_id, msg.message_id)) && !deliveryStore.has(dispatchKey("mail", msg.conversation_id, msg.message_id))).map((msg) => ({ kind: "mail", conversationID: msg.conversation_id || "", messageID: msg.message_id, sender: senderKey(msg), refused: false })) };
    },
    tell: (line) => deliverAwakening(options, { kind: "channel", content: line, meta: { type: "held" }, deliveryIntent: "wake" })
  });
  return { aside, options: { ...options, aside: { hold: (message) => aside.add(message), busy } } };
}
function announceMailEvent(options, dispatched, event) {
  if (!options.onMailEvent || event.type !== "mail_message") return;
  const messageID = typeof event.message_id === "string" ? event.message_id.trim() : "";
  const conversationID = typeof event.conversation_id === "string" ? event.conversation_id.trim() : "";
  if (!messageID || !conversationID) return;
  const key = dispatchKey("mail", conversationID, messageID);
  if (dispatched.has(key) || options.deliveryStore?.has(key)) return;
  const alias = typeof event.from_alias === "string" ? event.from_alias.trim() : "";
  if (alias && alias === options.self.alias.trim()) return;
  try {
    options.onMailEvent({ messageID, conversationID, encrypted: event.encrypted === true });
  } catch {
  }
}
function startEarlySenderReads(options, dispatched, event) {
  const start = options.trust.startEarlySenderReads;
  if (typeof start !== "function") return void 0;
  const messageID = typeof event.message_id === "string" ? event.message_id.trim() : "";
  const stableID = typeof event.from_stable_id === "string" ? event.from_stable_id.trim() : "";
  if (!messageID || !stableID || stableID === options.self.stableID.trim()) return void 0;
  const conversationID = typeof event.conversation_id === "string" ? event.conversation_id.trim() : "";
  const key = dispatchKey("mail", conversationID, messageID);
  if (dispatched.has(key) || options.deliveryStore?.has(key)) return void 0;
  try {
    return start.call(options.trust, stableID, typeof event.from_address === "string" ? event.from_address : "");
  } catch {
    return void 0;
  }
}
function eventDeliveryIntent(event) {
  switch (event.type) {
    case "mail_message":
    case "room_post":
      return "wake";
    case "chat_message":
      return event.sender_waiting ? "steer" : "wake";
    case "control_interrupt":
    case "control_pause":
    case "control_resume":
      return "steer";
    case "app_event":
      return event.delivery_intent || "ambient";
    default:
      return "ambient";
  }
}
function shouldRetryEvent(event) {
  return eventDeliveryIntent(event) !== "ambient";
}
function throwIfAborted(signal) {
  if (signal?.aborted) throw new Error("channel delivery aborted");
}
function abortableDelay(ms, signal) {
  return new Promise((resolve2, reject) => {
    if (signal?.aborted) {
      reject(new Error("channel delivery aborted"));
      return;
    }
    const timer = setTimeout(done, ms);
    function done() {
      signal?.removeEventListener("abort", onAbort);
      resolve2();
    }
    function onAbort() {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      reject(new Error("channel delivery aborted"));
    }
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}
function eventDispatchLane(event) {
  switch (event.type) {
    case "mail_message":
      return "mail";
    case "room_post":
      return "room";
    case "chat_message":
      return `chat:${event.session_id || event.conversation_id || "unknown"}`;
    case "app_event":
      return event.event_id ? `app:${event.event_id}` : "";
    default:
      return "";
  }
}
var FetchFailedError = class extends Error {
  constructor(cause) {
    const detail = cause instanceof Error ? cause.message : String(cause);
    super(detail, { cause });
    this.name = "FetchFailedError";
  }
};
async function fetchForDelivery(fetch2) {
  try {
    return await fetch2();
  } catch (error) {
    throw new FetchFailedError(error);
  }
}
function fetchRetryWait(error, attempt) {
  if (attempt >= FETCH_RETRY_DELAYS_MS.length) return void 0;
  const cause = error.cause;
  if (classifyStreamFailure(cause).kind !== "transient") return void 0;
  const after = Math.min((cause instanceof APIError ? cause.retryAfterSeconds ?? 0 : 0) * 1e3, FETCH_RETRY_AFTER_MAX_MS);
  return Math.max(FETCH_RETRY_DELAYS_MS[attempt], after);
}
var RetryableAwakeningError = class extends Error {
  constructor(cause) {
    const detail = cause instanceof Error ? cause.message : String(cause);
    super(detail, { cause });
    this.name = "RetryableAwakeningError";
  }
};
async function deliverAwakening(options, awakening) {
  const meta = Object.fromEntries(Object.entries(awakening.meta).map(([key, value]) => [key, sanitizeSummaryComponent(value)]));
  try {
    await options.onAwakening({ ...awakening, meta });
  } catch (error) {
    throw new RetryableAwakeningError(error);
  }
}
async function dispatchAgentEventWithRetry(options, dispatched, event, log, turn, streamEnd) {
  let attempt = 0;
  let fetchAttempt = 0;
  while (true) {
    throwIfAborted(options.signal);
    try {
      return await applyAgentEvent(options, dispatched, event, log, turn, attempt + fetchAttempt === 0);
    } catch (error) {
      throwIfAborted(options.signal);
      const wait = error instanceof FetchFailedError && options.fetchRetry !== false && !streamEnd?.aborted && shouldRetryEvent(event) ? fetchRetryWait(error, fetchAttempt) : void 0;
      if (wait !== void 0) {
        fetchAttempt += 1;
        const id = typeof event.message_id === "string" && event.message_id ? ` ${event.message_id}` : "";
        log(`aweb: could not fetch ${event.type}${id} (${error.message}); fetching it again in ${Math.round(wait / 1e3)} s (try ${fetchAttempt + 1} of ${FETCH_RETRY_DELAYS_MS.length + 1})`);
        const ends = [options.signal, streamEnd].filter((signal) => signal !== void 0);
        try {
          await abortableDelay(wait, AbortSignal.any(ends));
        } catch (ended) {
          throw options.signal?.aborted ? ended : error;
        }
        continue;
      }
      if (!(error instanceof RetryableAwakeningError) || !shouldRetryEvent(event) || attempt >= LANE_RETRY_DELAYS_MS.length) throw error;
      const detail = error.message;
      log(`aweb: delivery failed for ${event.type}; retrying after re-fetch (${detail})`);
      await abortableDelay(LANE_RETRY_DELAYS_MS[attempt], options.signal);
      attempt += 1;
    }
  }
}
function roomKey({ teamID, self }, messageID) {
  return `room:${teamID}:${self.stableID || self.did}:${messageID}`;
}
async function itsTurn(options, turn) {
  await turn;
  throwIfAborted(options.signal);
}
async function readAhead(options, turn, read) {
  const ahead = await read();
  const readAt = Date.now();
  await itsTurn(options, turn);
  return Date.now() - readAt > READ_AHEAD_MAX_AGE_MS ? read() : ahead;
}
async function openMessages(rows, open3) {
  return Promise.all(rows.map(async ({ msg, key, self, skip }) => {
    if (self || skip) return { msg, key, self, opened: () => open3(msg) };
    const opening = open3(msg);
    await opening.then(({ check }) => check?.asked).catch(() => {
    });
    return { msg, key, self, opened: () => opening };
  }));
}
async function applyAgentEvent(options, dispatched, event, log, turn, firstTry = true) {
  const claimed = /* @__PURE__ */ new Set();
  try {
    return await applyEvent(options, dispatched, event, log, turn, claimed, firstTry);
  } finally {
    for (const key of claimed) options.aside?.busy.delete(key);
  }
}
function claim(aside, claimed, key) {
  if (!aside || claimed.has(key)) return true;
  if (aside.busy.has(key)) {
    if (aside.again) aside.again.busy = true;
    return false;
  }
  aside.busy.add(key);
  claimed.add(key);
  return true;
}
async function applyEvent(options, dispatched, event, log, turn, claimed, firstTry) {
  if (!["mail_message", "chat_message", "room_post"].includes(event.type)) await itsTurn(options, turn);
  switch (event.type) {
    case "mail_message":
      return dispatchMailEvent(options, dispatched, event, log, turn, claimed, firstTry);
    case "chat_message":
      return dispatchChatEvent(options, dispatched, event, turn, claimed);
    case "room_post":
      await dispatchRoomPostEvent(options, dispatched, event, turn, claimed);
      break;
    case "control_pause":
    case "control_resume":
    case "control_interrupt":
      await deliverAwakening(options, {
        kind: "control",
        content: "",
        deliveryIntent: "steer",
        meta: {
          type: "control",
          signal: event.type.replace("control_", ""),
          signal_id: event.signal_id || ""
        }
      });
      break;
    case "app_event":
      return dispatchAppEvent(options, dispatched, event);
    default:
      break;
  }
  return true;
}
async function dispatchAppEvent(options, dispatched, event) {
  if (!event.event_id) return false;
  const key = dispatchKey("app", event.app_event_type || "app_event", event.event_id);
  if (dispatched.has(key) || options.deliveryStore?.has(key)) return true;
  const meta = {
    type: event.app_event_type || "app_event",
    event_id: event.event_id,
    app_id: event.app_id || "",
    app_event_type: event.app_event_type || "",
    resource_ref: event.resource_ref || "",
    producer_delivery_intent: event.producer_delivery_intent || ""
  };
  const payload = event.payload && typeof event.payload === "object" ? event.payload : void 0;
  if (payload) meta.payload = summarizePayload(payload);
  const intent = event.delivery_intent || "ambient";
  await deliverAwakening(options, {
    kind: "app",
    content: formatAppEventSummary(event, payload),
    deliveryIntent: intent,
    meta
  });
  await persistDeliveryMark(options, dispatched, key, event, eventDispatchLane(event));
  return true;
}
async function dispatchMailEvent(options, dispatched, event, log, turn, claimed, firstTry) {
  if (options.cursorPresentation && !event.message_id?.trim()) return false;
  let applied = true;
  const earlyKeyRead = firstTry ? startEarlySenderReads(options, dispatched, event) : void 0;
  const delivered = (key) => dispatched.has(key) || !!options.deliveryStore?.has(key);
  const { aside } = options, senders = /* @__PURE__ */ new Map();
  const messages = await readAhead(options, turn, async () => {
    emitTrace(options, "exact_fetch_started", event, "mail");
    const messages2 = await fetchForDelivery(() => fetchInbox(options.client, true, MAIL_FETCH_LIMIT, event.message_id, log, options.self, options.signal));
    emitTrace(options, "exact_fetch_completed", event, "mail");
    const presentationRoster = options.trust.newPresentationRoster?.();
    const rows = messages2.map((msg) => {
      const key = dispatchKey("mail", msg.conversation_id || event.conversation_id, msg.message_id);
      const self = isSelfSender(msg.from_alias, msg.from_address, msg.from_stable_id, msg.from_did, msg.sender_membership, options.self);
      senders.set(key, senderKey(msg));
      return { msg, key, self, skip: !!msg.verification_error || delivered(key) };
    });
    return openMessages(rows, async (msg) => {
      const messageEvent = eventForMessage(event, msg.message_id, msg.conversation_id);
      const encrypted = isEncryptedMessage(msg);
      emitTrace(options, "decrypt_started", messageEvent, "mail");
      const decrypt = await resolveMailForDelivery(options, msg);
      emitTrace(options, "decrypt_completed", messageEvent, "mail");
      if (!decrypt) return { encrypted };
      emitTrace(options, "trust_started", messageEvent, "mail");
      return { encrypted, check: checkMessageSender(
        options,
        msg,
        msg.from_alias,
        msg.from_address,
        msg.to_did,
        msg.to_stable_id,
        messageEvent,
        "mail",
        presentationRoster,
        msg.message_id === event.message_id ? earlyKeyRead : void 0
      ) };
    });
  });
  for (const { msg, key, self, opened } of messages) {
    const messageEvent = eventForMessage(event, msg.message_id, msg.conversation_id);
    if (msg.verification_error) {
      const conversationID2 = msg.conversation_id || event.conversation_id || "";
      if (aside && !delivered(key)) await aside.hold({ kind: "mail", conversationID: conversationID2, messageID: msg.message_id, sender: senders.get(key), refused: true });
      else applied = false;
      try {
        await options.undeliveredLog?.record({
          messageID: msg.message_id,
          from: shownSender(msg, msg.from_alias, options.teamID).from,
          reason: "verification_error"
        });
      } catch (error) {
        const detail = error instanceof Error ? error.message : String(error);
        log(`aweb: could not record undelivered message ${JSON.stringify(msg.message_id)}: ${detail}`);
      }
      continue;
    }
    if (self) continue;
    const conversationID = msg.conversation_id || event.conversation_id;
    if (delivered(key)) {
      if (options.mailAcknowledgment !== "manual" && !msg.read_at) {
        emitTrace(options, "ack_started", messageEvent, "mail");
        await ackMessage(options.client, msg.message_id);
        emitTrace(options, "ack_completed", messageEvent, "mail");
      }
      continue;
    }
    const transport = { message_id: msg.message_id };
    if (conversationID) transport.conversation_id = conversationID;
    if (!claim(aside, claimed, key)) continue;
    const { encrypted, check } = await opened();
    if (!check) {
      if (aside) {
        await aside.hold({ kind: "mail", conversationID: conversationID || "", messageID: msg.message_id, sender: senders.get(key), refused: true });
        continue;
      }
      applied = false;
      await deliverAwakening(options, presentMessageAwakening({
        kind: "mail",
        content: "",
        meta: { ...transport, from: shownSender(msg, msg.from_alias, options.teamID).from, decrypted: "false" },
        deliveryIntent: "wake"
      }));
      continue;
    }
    const trust = await check.judge();
    emitTrace(options, "trust_completed", messageEvent, "mail");
    if (trust.withoutAddress) msg.from_address = void 0;
    msg.verification_status = trust.status;
    const authenticated = isTrustedVerificationStatus(msg.verification_status);
    if (!authenticated) Object.assign(msg, msg.projected_sender);
    const from = shownSender(msg, msg.from_alias, options.teamID);
    msg.from_address = from.address;
    const responsibility = typeof options.trust.verifyResponsibility === "function" ? await options.trust.verifyResponsibility(msg, authenticated, trust.keyFrom) : await readReceivedIdChain(msg, authenticated, { evidence: async () => null });
    const meta = {
      type: "mail",
      from: from.from,
      ...transport,
      ...messageTrustMetadata({ status: msg.verification_status, subject: receivedIdSubject(msg), responsibility })
    };
    if (msg.subject) meta.subject = msg.subject;
    if (msg.priority && msg.priority !== "normal") meta.priority = msg.priority;
    Object.assign(meta, sentAtMetadata(msg.created_at));
    if (encrypted) Object.assign(meta, { encrypted: "true", decrypted: "true" });
    Object.assign(meta, senderMembershipMetadata(msg.sender_membership));
    if (aside && !isTrustedVerificationStatus(meta.trust_status)) {
      const refused = withholdsMessageContent(meta.trust_status);
      await aside.hold({ kind: "mail", conversationID: conversationID || "", messageID: msg.message_id, sender: senders.get(key), refused });
      continue;
    }
    emitTrace(options, "notification_started", messageEvent, "mail");
    await deliverAwakening(options, presentMessageAwakening({
      kind: "mail",
      content: msg.body,
      meta,
      deliveryIntent: "wake"
    }));
    emitTrace(options, "notification_accepted", messageEvent, "mail");
    await persistDeliveryMark(options, dispatched, key, messageEvent, "mail");
    if (options.mailAcknowledgment !== "manual") {
      emitTrace(options, "ack_started", messageEvent, "mail");
      await ackMessage(options.client, msg.message_id);
      emitTrace(options, "ack_completed", messageEvent, "mail");
    }
  }
  return applied;
}
async function dispatchRoomPostEvent(options, dispatched, event, turn, claimed) {
  if (!options.teamID || event.team_id !== options.teamID || !event.room_id || !event.message_id) {
    throw new Error("room notice does not match the selected team");
  }
  const key = roomKey(options, event.message_id);
  const { teamID } = options, { room_id: roomID, message_id: messageID } = event;
  const delivered = () => dispatched.has(key) || !!options.deliveryStore?.has(key);
  const read = async () => {
    if (delivered()) return void 0;
    let post2;
    try {
      post2 = await fetchRoomMessage(options.client, teamID, roomID, messageID);
    } catch (error) {
      if (options.aside && (error instanceof RoomPostRefusedError || error instanceof APIError && [403, 404, 410].includes(error.statusCode))) return "refused";
      throw error;
    }
    const check2 = checkMessageSender(options, post2, post2.from_alias, post2.from_address, void 0, void 0, event, "room");
    await check2.asked.catch(() => {
    });
    return { post: post2, check: check2 };
  };
  const ahead = await readAhead(options, turn, read);
  if (delivered()) {
    await ackRoomNotice(options.client, event.message_id);
    return;
  }
  if (!claim(options.aside, claimed, key)) return;
  const answer = ahead ?? await read();
  const setAside = (refused, sender2) => options.aside.hold({ kind: "room", conversationID: roomID, messageID, sender: sender2, refused });
  if (answer === "refused") return setAside(true, senderKey({ from_address: `room:${roomID}` }));
  const { post, check } = answer, sender = senderKey(post);
  const trust = await check.judge();
  if (trust.withoutAddress) post.from_address = void 0;
  post.verification_status = trust.status;
  const authenticated = isTrustedVerificationStatus(post.verification_status);
  const responsibility = typeof options.trust.verifyResponsibility === "function" ? await options.trust.verifyResponsibility(post, authenticated, trust.keyFrom) : await readReceivedIdChain(post, authenticated, { evidence: async () => null });
  if (!authenticated || idRequestDisposition(responsibility, receivedIdSubject(post), true).ordinary === "refuse") {
    if (options.aside) {
      const { trust_status: status } = messageTrustMetadata({ status: post.verification_status, subject: receivedIdSubject(post), responsibility });
      return setAside(withholdsMessageContent(status), sender);
    }
    throw new Error("room post sender verification failed");
  }
  const safe = (value) => truncateText(sanitizeSummaryComponent(terminalInputSafeText(value)), 160);
  await deliverAwakening(options, {
    kind: "room",
    content: `New team room post from ${safe(post.from_alias)}: ${safe(post.subject)}.${roomReadInstruction(options.roomReader)}`,
    deliveryIntent: "wake",
    meta: { type: "room", message_id: post.message_id, room_id: post.room_id, team_id: options.teamID, from: safe(post.from_alias), trust_status: post.verification_status || "unknown", verified: "true", responsibility: JSON.stringify(responsibility) }
  });
  await persistDeliveryMark(options, dispatched, key, event, "room");
  await ackRoomNotice(options.client, post.message_id);
}
async function dispatchChatEvent(options, dispatched, event, turn, claimed) {
  const sessionID = event.session_id;
  if (!sessionID) return false;
  let applied = true;
  const lane = eventDispatchLane(event);
  const delivered = (key) => dispatched.has(key) || !!options.deliveryStore?.has(key);
  const { aside } = options, senders = /* @__PURE__ */ new Map();
  const messages = await readAhead(options, turn, async () => {
    emitTrace(options, "exact_fetch_started", event, lane);
    const messages2 = await fetchForDelivery(async () => {
      if (!aside?.again) return fetchHistory(options.client, sessionID, true, CHAT_FETCH_LIMIT, event.message_id, options.signal);
      const { again } = aside, unread = await fetchHistory(options.client, sessionID, true, CHAT_FETCH_LIMIT, void 0, options.signal);
      if (unread.length >= CHAT_FETCH_LIMIT && !unread.some((msg) => msg.message_id === event.message_id)) again.busy = true;
      return unread.filter((msg) => msg.message_id === event.message_id || senderKey(msg) === again.sender);
    });
    emitTrace(options, "exact_fetch_completed", event, lane);
    const presentationRoster = options.trust.newPresentationRoster?.();
    const rows = messages2.map((msg) => {
      const key = dispatchKey("chat", msg.conversation_id || event.conversation_id || sessionID, msg.message_id);
      const self = isSelfSender(msg.from_agent, msg.from_address, msg.from_stable_id, msg.from_did, msg.sender_membership, options.self);
      senders.set(key, senderKey(msg));
      return { msg, key, self, skip: delivered(key) };
    });
    return openMessages(rows, async (msg) => {
      const messageEvent = eventForMessage(event, msg.message_id, msg.conversation_id || event.conversation_id || sessionID);
      const encrypted = isEncryptedMessage(msg);
      emitTrace(options, "decrypt_started", messageEvent, lane);
      const decrypt = await resolveChatForDelivery(options, sessionID, msg);
      emitTrace(options, "decrypt_completed", messageEvent, lane);
      if (!decrypt) return { encrypted };
      emitTrace(options, "trust_started", messageEvent, lane);
      return { encrypted, check: checkMessageSender(
        options,
        msg,
        msg.from_agent,
        msg.from_address,
        msg.to_did,
        msg.to_stable_id,
        messageEvent,
        lane,
        presentationRoster
      ) };
    });
  });
  const presentedMessageIds = [];
  for (const { msg, key, self, opened } of messages) {
    const conversationID = msg.conversation_id || event.conversation_id || sessionID;
    const messageEvent = eventForMessage(event, msg.message_id, conversationID);
    if (self) continue;
    if (delivered(key)) {
      presentedMessageIds.push(msg.message_id);
      continue;
    }
    const transport = { session_id: sessionID, message_id: msg.message_id };
    if (conversationID) transport.conversation_id = conversationID;
    if (!claim(aside, claimed, key)) continue;
    const { encrypted, check } = await opened();
    if (!check) {
      if (aside) {
        await aside.hold({ kind: "chat", conversationID: sessionID, messageID: msg.message_id, sender: senders.get(key), refused: true });
        continue;
      }
      applied = false;
      await deliverAwakening(options, presentMessageAwakening({
        kind: "chat",
        content: "",
        meta: { ...transport, from: shownSender(msg, msg.from_agent, options.teamID).from, decrypted: "false" },
        deliveryIntent: event.sender_waiting ? "steer" : "wake"
      }));
      continue;
    }
    const trust = await check.judge();
    emitTrace(options, "trust_completed", messageEvent, lane);
    if (trust.withoutAddress) msg.from_address = void 0;
    msg.verification_status = trust.status;
    const authenticated = isTrustedVerificationStatus(msg.verification_status);
    if (!authenticated) Object.assign(msg, msg.projected_sender);
    const from = shownSender(msg, msg.from_agent, options.teamID);
    msg.from_address = from.address;
    const responsibility = typeof options.trust.verifyResponsibility === "function" ? await options.trust.verifyResponsibility(msg, authenticated, trust.keyFrom) : await readReceivedIdChain(msg, authenticated, { evidence: async () => null });
    const meta = {
      type: "chat",
      from: from.from,
      ...transport,
      ...messageTrustMetadata({ status: msg.verification_status, subject: receivedIdSubject(msg), responsibility })
    };
    if (event.sender_waiting) meta.sender_waiting = "true";
    if (msg.sender_leaving) meta.sender_leaving = "true";
    Object.assign(meta, sentAtMetadata(msg.timestamp));
    if (encrypted) Object.assign(meta, { encrypted: "true", decrypted: "true" });
    Object.assign(meta, senderMembershipMetadata(msg.sender_membership));
    if (aside && !isTrustedVerificationStatus(meta.trust_status)) {
      const refused = withholdsMessageContent(meta.trust_status);
      await aside.hold({ kind: "chat", conversationID: sessionID, messageID: msg.message_id, sender: senders.get(key), refused });
      continue;
    }
    emitTrace(options, "notification_started", messageEvent, lane);
    await deliverAwakening(options, presentMessageAwakening({
      kind: "chat",
      content: msg.body,
      meta,
      deliveryIntent: event.sender_waiting ? "steer" : "wake"
    }));
    emitTrace(options, "notification_accepted", messageEvent, lane);
    await persistDeliveryMark(options, dispatched, key, messageEvent, lane);
    presentedMessageIds.push(msg.message_id);
  }
  if (options.chatAcknowledgment !== "manual" && presentedMessageIds.length > 0) {
    emitTrace(options, "ack_started", event, lane);
    await markRead(options.client, sessionID, presentedMessageIds);
    emitTrace(options, "ack_completed", event, lane);
  }
  return applied;
}
var savedPins = /* @__PURE__ */ new WeakMap();
async function takeSavedPins(options) {
  const { pinStore } = options, path = options.pinStorePath || DEFAULT_PIN_STORE_PATH;
  if (pinStore.hasUndurableChanges()) return;
  const file = statSync(path, { bigint: true, throwIfNoEntry: false });
  if (!file) return;
  const seen = `${file.ino} ${file.size} ${file.mtimeNs}`;
  if (seen === savedPins.get(pinStore)) return;
  const text2 = await readPins(path);
  if (text2 === void 0) return;
  if (!text2.trim()) throw new Error(`trust pin store at ${path} is empty`);
  pinStore.replaceWithDurableState(PinStore.fromYAML(text2));
  savedPins.set(pinStore, seen);
}
async function commitPinStore(options) {
  const writer = options.pinStoreWriter || createLocalAWPinStoreWriter({
    workdir: options.workdir,
    awCommand: options.awCommand
  });
  const path = options.pinStorePath || DEFAULT_PIN_STORE_PATH;
  try {
    await options.pinStore.commit(writer, path);
  } catch (error) {
    if (error instanceof PinStoreCASConflictError) {
      options.pinStore.replaceWithDurableState(await loadPinStore(path));
    }
    throw error;
  }
}
function checkMessageSender(options, msg, fromAlias, fromAddress, toDID, toStableID, event, lane, presentationRoster, earlyKeyRead) {
  const signedAddress = msg.signed_from?.includes("/") ? msg.signed_from.trim() : "";
  const senderAddress = signedAddress || fromAddress?.trim() || "";
  const trustAddress = senderTrustReference(senderAddress, msg.from_stable_id, msg.from_did);
  const resolveTrustMetadata = options.trust.resolveTrustMetadata;
  const ask = async () => typeof resolveTrustMetadata === "function" ? resolveTrustMetadata.call(
    options.trust,
    msg.verification_status,
    trustAddress,
    msg.from_stable_id,
    toDID,
    toStableID,
    {
      // Read-time attestation stays on the HTTP record; local decrypt and
      // signed-envelope normalization cannot supply membership authority.
      senderAddress,
      senderMembership: msg.sender_membership,
      senderIdChain: msg.id_chain,
      presentationRoster,
      senderTeamID: msg.signed_from_team_id,
      projectedSenderDID: msg.projected_from_did,
      signedName: msg.signed_from,
      senderName: fromAlias,
      pinStore: options.pinStore,
      fromDID: msg.from_did,
      // A message to a name signs a name. The address of the row then says which registry is
      // asked, and that registry whether the address is this ID's; the home says the key.
      verificationAddress: senderAddress || fromAlias || "",
      // One check takes it: a second attempt reads again.
      earlyKeyRead
    }
  ) : void 0;
  let asked = ask();
  asked.catch(() => {
  });
  const judge = async () => {
    let attempt = 0;
    while (true) {
      attempt += 1;
      const resolvedMetadata = await (asked ?? ask());
      asked = void 0;
      try {
        const trust = await options.pinStore.runExclusive(async () => {
          emitTrace(options, "lock_acquired", event, lane);
          try {
            await takeSavedPins(options);
          } catch (error) {
            console.error("aweb: sender state unavailable:", error);
            const proved = isTrustedVerificationStatus(msg.verification_status);
            return { status: proved ? "verification_stale" : msg.verification_status, stored: false };
          }
          const trust2 = await normalizeMessageTrust(
            options,
            msg,
            trustAddress,
            msg.signed_from || fromAddress || fromAlias || "",
            toDID,
            toStableID,
            resolvedMetadata
          );
          if (trust2.stored || options.pinStore.hasUndurableChanges()) {
            emitTrace(options, "pin_commit_started", event, lane);
            await commitPinStore(options);
            emitTrace(options, "pin_commit_completed", event, lane);
          }
          return trust2;
        });
        if (!trust.moved || attempt >= PIN_STORE_CAS_MAX_ATTEMPTS) {
          if (signedAddress && isTrustedVerificationStatus(trust.status) && msg.from_address !== signedAddress) {
            msg.from_address = signedAddress.includes(":") ? void 0 : signedAddress;
          }
          return trust;
        }
      } catch (error) {
        if (!(error instanceof PinStoreCASConflictError) || attempt >= PIN_STORE_CAS_MAX_ATTEMPTS) {
          throw error;
        }
      }
    }
  };
  return { asked, judge };
}
async function persistDeliveryMark(options, dispatched, key, event, lane) {
  emitTrace(options, "durable_mark_started", event, lane);
  if (options.deliveryStore) {
    options.deliveryStore.mark(key);
    try {
      await options.deliveryStore.save();
    } catch (error) {
      options.deliveryStore.unmark(key);
      throw error;
    }
  }
  dispatched.add(key);
  emitTrace(options, "durable_mark_completed", event, lane);
}
async function normalizeMessageTrust(options, msg, trustAddress, verificationAddress, toDID, toStableID, resolvedMetadata) {
  const args = [
    options.pinStore,
    msg.verification_status,
    trustAddress,
    msg.from_did,
    msg.from_stable_id,
    toDID,
    toStableID,
    msg.rotation_announcement,
    msg.replacement_announcement,
    verificationAddress
  ];
  return options.trust.normalizeResolvedTrust(...args, resolvedMetadata);
}
function claimSender(msg, signed) {
  msg.verification_status = "unverified";
  if (!signed) return;
  const address = msg.from_address?.includes("/") ? msg.from_address : "";
  const signer = { did: signed.from_did, stableID: signed.from_stable_id, address: signed.signed_from };
  if (!confirms(signer, { did: msg.from_did || "", stableID: msg.from_stable_id || "", address })) {
    msg.verification_status = "identity_mismatch";
    return;
  }
  msg.verification_status = "verified";
  msg.projected_from_did ??= msg.from_did;
  msg.projected_sender = { from_stable_id: msg.from_stable_id, from_address: msg.from_address };
  Object.assign(msg, signed);
  if (signed.signed_from) msg.from_address = signed.signed_from;
}
async function resolveMailForDelivery(options, msg) {
  const form = messageRowForm(msg);
  if (form !== "encrypted") return form === "plaintext";
  if (!options.localDecrypt?.mailMessage) return false;
  try {
    const decrypted = await options.localDecrypt.mailMessage(msg.message_id);
    if (!wasOpened(decrypted)) return false;
    const authenticated = await verifyDecryptedMessage(msg, decrypted, "mail", msg.conversation_id, options.self);
    claimSender(msg, authenticated);
    msg.subject = decrypted.subject;
    msg.body = decrypted.body;
    return true;
  } catch {
    return false;
  }
}
async function resolveChatForDelivery(options, sessionID, msg) {
  const form = messageRowForm(msg);
  if (form !== "encrypted") return form === "plaintext";
  if (!options.localDecrypt?.chatMessage) return false;
  try {
    const decrypted = await options.localDecrypt.chatMessage(sessionID, msg.message_id);
    if (!wasOpened(decrypted)) return false;
    const authenticated = await verifyDecryptedMessage(msg, decrypted, "chat", sessionID, options.self);
    claimSender(msg, authenticated);
    msg.body = decrypted.body;
    return true;
  } catch {
    return false;
  }
}
function sentAtMetadata(stamp) {
  const sent = Date.parse(stamp ?? "");
  return Number.isFinite(sent) ? { sent_at: new Date(sent).toISOString() } : {};
}
function senderMembershipMetadata(membership) {
  if (!membership || typeof membership.team_id !== "string" || !membership.team_id || typeof membership.state !== "string") return {};
  return { sender_team_id: membership.team_id, sender_membership_state: membership.state };
}
function roomReadInstruction(roomReader) {
  const command = roomReader === void 0 ? "aw room read" : roomReader.trim();
  return command ? ` Read it: ${command}` : "";
}
function mailThreadTeaching(cliName = "aw") {
  return `Answer in the conversation: ${cliName} mail reply <message_id> --body-file <file>. Start a new thread only for a new topic: ${cliName} mail send --to <recipient> --subject <subject> --body-file <file>.`;
}
var MAIL_THREAD_TEACHING = mailThreadTeaching("aw");
function pruneDispatched(dispatched) {
  if (dispatched.size <= MAX_DISPATCHED_IDS) return;
  const excess = dispatched.size - MAX_DISPATCHED_IDS;
  let removed = 0;
  for (const id of dispatched) {
    if (removed >= excess) break;
    dispatched.delete(id);
    removed++;
  }
}
function dispatchKey(channel, conversationID, messageID) {
  const conversation = (conversationID || "").trim();
  return `${channel}:${conversation}:${messageID}`;
}
function summarizePayload(payload) {
  const json2 = JSON.stringify(payload);
  if (!json2) return "";
  return truncateText(json2, MAX_APP_EVENT_PAYLOAD_LENGTH);
}
function formatAppEventSummary(event, payload) {
  const parts = [sanitizeSummaryComponent(event.app_event_type || "app_event") || "app_event"];
  const resourceRef = sanitizeSummaryComponent(event.resource_ref || "");
  if (resourceRef) parts.push(resourceRef);
  const payloadSummary = payload ? summarizePayloadFields(payload) : "";
  if (payloadSummary) parts.push(payloadSummary);
  return parts.join(APP_EVENT_SUMMARY_SEPARATOR);
}
function summarizePayloadFields(payload) {
  return Object.entries(payload).map(([key, value]) => `${sanitizeSummaryComponent(key)}=${formatPayloadSummaryValue(value)}`).filter((part) => part.trim() !== "").join(", ");
}
function formatPayloadSummaryValue(value) {
  if (typeof value === "string") return truncateText(sanitizeSummaryComponent(value), MAX_APP_EVENT_VALUE_LENGTH);
  if (typeof value === "number" || typeof value === "boolean" || value === null) {
    return String(value);
  }
  const json2 = JSON.stringify(value);
  return truncateText(sanitizeSummaryComponent(json2 || String(value)), MAX_APP_EVENT_VALUE_LENGTH);
}
function sanitizeSummaryComponent(value) {
  return value.replace(/[\u0000-\u001F\u007F-\u009F\u2028\u2029]+/g, " ").trim();
}
function truncateText(value, maxLength) {
  if (value.length <= maxLength) return value;
  if (maxLength <= 3) return value.slice(0, maxLength);
  return `${value.slice(0, maxLength - 3)}...`;
}
function shownSender(msg, name, readerTeam) {
  const permanent = [msg.from_stable_id, msg.from_did, msg.sender_membership?.member_did_aw].some((id) => id?.trim().startsWith("did:aw:"));
  const address = permanent ? (msg.from_address || "").trim() : "";
  if (address) return { from: address, address };
  const { team_id: teamID = "", state, member_alias: alias } = msg.sender_membership ?? {};
  const shown = (alias || name || "").trim();
  if (!shown || state === "active" && teamID === readerTeam) return { from: shown, address };
  return { from: state === "active" && teamID && !permanent ? `${teamID}/${shown}` : `${shown}${TEAM_NOT_KNOWN}`, address };
}
function senderTrustReference(address, stableID, did) {
  return stableID ? address || stableID : did || "";
}
function isSelfSender(alias, address, stableID, did, membership, self) {
  const msgAddress = (address || "").trim();
  const msgStableID = (stableID || "").trim();
  const msgDID = (did || "").trim();
  const selfAddress = self.address.trim();
  const selfStableID = self.stableID.trim();
  const selfDID = self.did.trim();
  const ids = [msgStableID, msgDID].filter(Boolean);
  if (selfDID && membership?.member_did_key === selfDID) return true;
  if (selfStableID && membership?.member_did_aw === selfStableID) return true;
  if (ids.length > 0 && (selfStableID || selfDID)) return ids.some((id) => id === selfStableID || id === selfDID);
  if (selfAddress && msgAddress) return selfAddress === msgAddress;
  if ((selfAddress || selfStableID || selfDID) && (msgAddress || ids.length > 0)) return false;
  const selfAlias = self.alias.trim();
  if (!selfAlias) return false;
  return (alias || "").trim() === selfAlias;
}

// packages/channel-core/src/terminal.ts
function terminalInputSafeText(text2) {
  return text2.replace(/\r\n?/g, "\n").replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F\u0080-\u009F]/g, "");
}
function quotedAbsolutePath(path) {
  if (!path.startsWith("/") || /[\x00-\x1F\x7F-\u009F\u2028\u2029]/.test(path)) return void 0;
  if (/^[A-Za-z0-9_@%+=:,./-]+$/.test(path)) return path;
  return "'" + path.replace(/'/g, "'\\''") + "'";
}

// packages/channel-core/src/hearing.ts
import { spawn as spawn2 } from "node:child_process";
import { isAbsolute as isAbsolute2 } from "node:path";
var PRODUCER = "aweb.messaging";
var DEAF_AFTER_MS = 2e4;
var MESSAGE_MAX = 200;
var CALL_MS = 1e4;
var RETRY_MS = 6e4;
function deafMessage(reason) {
  const said = reason.replace(/[\p{C}\p{Zl}\p{Zp}\s]+/gu, " ").trim();
  const message = [...`It cannot hear its mail: ${said || "its connection to the service is not open"}`];
  return message.length > MESSAGE_MAX ? `${message.slice(0, MESSAGE_MAX - 1).join("")}\u2026` : message.join("");
}
function hearing(env, { run = callKernel, afterMs = DEAF_AFTER_MS } = {}) {
  const [kernel, node, home] = [env.AWEB_STANDING_KERNEL ?? "", env.AWEB_STANDING_NODE ?? "", env.OATS_INSTANCE_HOME ?? ""];
  const able = [kernel, node, home].every((path) => isAbsolute2(path));
  let timer, retry, stopped = false, reason = "";
  let wanted, held, settling;
  const settle = async () => {
    while (wanted !== held) {
      const next = wanted;
      const args = next ? ["set", "--reason", "attention", `--message=${next}`] : ["clear"];
      if (!await run(node, [kernel, "instance", "waiting", ...args, "--producer", PRODUCER, "--home", home, "--json"])) {
        held = void 0;
        if (wanted !== next) continue;
        if (!stopped) retry = setTimeout(() => {
          void want(wanted ?? null);
        }, RETRY_MS).unref();
        return;
      }
      held = next;
    }
  };
  const want = (message) => {
    wanted = message;
    clearTimeout(retry);
    if (!able) return Promise.resolve();
    settling ??= settle().finally(() => {
      settling = void 0;
    });
    return settling;
  };
  const soon = () => {
    clearTimeout(timer);
    timer = void 0;
  };
  const away = (why) => {
    reason = why || reason;
    if (wanted) {
      void want(deafMessage(reason));
      return;
    }
    timer ??= setTimeout(() => {
      timer = void 0;
      void want(deafMessage(reason));
    }, afterMs);
    timer.unref();
  };
  away(void 0);
  return {
    state({ state, cause, detail }) {
      if (state === "disconnected") away(detail || cause);
      else if (state === "refused") {
        soon();
        void want(deafMessage(detail || cause || ""));
      } else {
        soon();
        reason = "";
        void want(null);
      }
    },
    ended(why) {
      soon();
      return want(deafMessage(why));
    },
    stop() {
      stopped = true;
      soon();
      clearTimeout(retry);
    }
  };
}
function callKernel(node, args) {
  return new Promise((done) => {
    const child = spawn2(node, args, { stdio: "ignore", timeout: CALL_MS });
    child.once("error", () => done(false));
    child.once("close", (code) => done(code === 0));
  });
}

// packages/channel-core/src/stdio_wire.ts
function streamStateLine(state) {
  const line = { type: "stream_state", state: state.state };
  if (state.cause !== void 0) line.cause = state.cause;
  if (state.detail !== void 0) line.detail = state.detail;
  if (state.retryInMs !== void 0) line.retry_in_ms = state.retryInMs;
  if (state.nextAttemptAt !== void 0) line.next_attempt_at_ms = state.nextAttemptAt;
  if (state.endedRefusal !== void 0) line.ended_refusal = state.endedRefusal;
  if (state.startsEpisode) line.starts_episode = true;
  return line;
}
function mailEventLine(event) {
  return { type: "mail_event", message_id: event.messageID, conversation_id: event.conversationID, encrypted: event.encrypted };
}
function stdioAwakening(awakening, seat) {
  const client = quotedAbsolutePath(seat.client);
  const home = quotedAbsolutePath(seat.identityHome);
  if (!client || !home) throw new Error("the bound client and the identity home must be absolute paths without control characters");
  const content = withheldMessageNotice(awakening, taughtCommand(client, home));
  return content === void 0 ? awakening : { ...awakening, content };
}

// cli/go/aweb/internal/channelstdio/channel_stdio_entry.ts
function parseInit(raw) {
  if (!raw) throw new Error("missing init");
  const init = JSON.parse(raw);
  for (const key of ["identity_home", "aw_command", "pin_store_path", "delivery_store_path", "undelivered_log_path", "team", "service_base", "registry", "user_agent"]) {
    if (typeof init[key] !== "string" || !init[key]) throw new Error(`init needs ${key}`);
  }
  for (const key of ["identity_registry", "team_registry"]) {
    if (typeof init[key] !== "string") throw new Error(`init needs ${key}`);
  }
  return init;
}
var ears = hearing(process.env);
async function main() {
  const init = parseInit(process.argv[2]);
  nameRequests(init.user_agent);
  const workdir = process.cwd();
  const load2 = async () => {
    const loaded = await resolveConfig(workdir, { identityHome: init.identity_home, teamID: init.team });
    if (loaded.teamID !== init.team || loaded.storedBaseURL !== init.service_base || loaded.teamServiceURL !== init.service_base || loaded.storedIdentityRegistryURL !== init.identity_registry || loaded.teamRegistryURL !== init.team_registry) {
      throw new Error(`the service binding changed after aweb verified it; restart the channel`);
    }
    return { ...loaded, registryURL: init.registry };
  };
  const config = await load2();
  const client = createChannelClient(config, createLocalAWStandingSource({ workdir, awCommand: init.aw_command, identityHome: init.identity_home, teamID: config.teamID }));
  const abort = new AbortController();
  process.once("SIGINT", () => abort.abort());
  process.once("SIGTERM", () => abort.abort());
  process.stdin.once("end", () => abort.abort());
  process.stdin.resume();
  abort.signal.addEventListener("abort", () => ears.stop(), { once: true });
  startPresenceHeartbeat(client, abort.signal, console.error);
  const pinStore = await loadSessionPinStore((message) => {
    void end(`trust pin store unreadable or corrupt: ${message}`);
  }, () => loadPinStore(init.pin_store_path));
  if (!pinStore) return;
  const trust = new SenderTrustManager(client, createRegistryResolver({ ...config, defaultRegistryURL: null }), config.teamID, config.did, config.stableID);
  const self = { alias: config.alias, address: config.address, did: config.did, stableID: config.stableID };
  await startChannelLoop({
    client,
    pinStore,
    pinStorePath: init.pin_store_path,
    pinStoreWriter: createLocalAWPinStoreWriter({ workdir, awCommand: init.aw_command }),
    trust,
    self,
    signal: abort.signal,
    // Each change of the stream's state is also a typed line, for the
    // reader's status (packages/channel-core/src/stdio_wire.ts). It is not
    // an awakening: the refusal that starts an episode is presented on its
    // own, as the channel loop's awakening. stderr keeps the text.
    onStreamState: (state) => {
      ears.state(state);
      process.stdout.write(`${JSON.stringify(streamStateLine(state))}
`);
      if (state.state !== "connected") console.error(formatEventStreamState(state));
    },
    // A reader that asked for it is told of a mail's event before the mail
    // is fetched, so that it can show the sender that the mail arrived
    // (packages/channel-core/src/stdio_wire.ts). The awakening follows.
    onMailEvent: process.env.AWEB_CHANNEL_MAIL_EVENTS === "1" ? (event) => {
      process.stdout.write(`${JSON.stringify(mailEventLine(event))}
`);
    } : void 0,
    // Writing the line is the presentation: the reader owns the agent. A
    // command the awakening teaches names this seat's client and home.
    onAwakening: (awakening) => new Promise((resolve2, reject) => {
      const line = stdioAwakening(awakening, { client: init.aw_command, identityHome: init.identity_home });
      process.stdout.write(`${JSON.stringify(line)}
`, (error) => error ? reject(error) : resolve2());
    }),
    // The integration acks mail itself once it has handled the message
    // (aweb mail ack), so refused or failed mail stays unread and can be
    // recovered from the inbox. The delivery store keeps this channel from
    // presenting it again. Chat is marked read on presentation, as core does,
    // unless the integration says it marks that itself too (aweb chat read).
    mailAcknowledgment: "manual",
    chatAcknowledgment: process.env.AWEB_CHANNEL_CHAT_READ === "manual" ? "manual" : "delivery",
    deliveryStorePath: init.delivery_store_path,
    undeliveredLogPath: init.undelivered_log_path,
    localDecrypt: createLocalAWDecryptProvider({ workdir, awCommand: init.aw_command, identityHome: init.identity_home, teamID: config.teamID }),
    teamID: config.teamID,
    workdir,
    awCommand: init.aw_command,
    // aweb has no room reader: the notice keeps its IDs and teaches none.
    roomReader: "",
    reloadCredentials: createChannelCredentialReload({ client, config, load: load2, self, trust }),
    log: (message) => console.error(message)
  });
}
async function end(reason) {
  console.error(`[aweb-channel] fatal: ${reason}`);
  await ears.ended(reason);
  process.exit(1);
}
main().catch((error) => end(error instanceof Error ? error.message : String(error)));
/*! Bundled license information:

@noble/ed25519/index.js:
  (*! noble-ed25519 - MIT License (c) 2019 Paul Miller (paulmillr.com) *)
*/
