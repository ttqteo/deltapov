
const log = require('log-util');
const commander = require('commander');
const usageTracker = require('usage-tracker');

const config = require('./config');
const startServer = require('./server');
const startWatcher = require('./watcher');
const packageJson = require('../package.json');
const configKey = require('../constant/config');

const EMPTY_STRING = '';
const USAGE_TRACKER_ID_KEY = 'usage-tracker-id';

const formatWatch = (value) => {
    let result = value;
    if (isNaN(Number(value))) {
        result = 0;
    } else if (value < 0) {
        result = 0;
    }
    return result;
};

const formatDirectory = (value) => {
    let absoluteWorkingDirectory = process.cwd();
    if (path.isAbsolute(value)) {
        absoluteWorkingDirectory = value;
    } else {
        absoluteWorkingDirectory = path.join(absoluteWorkingDirectory, value);
    }
    return absoluteWorkingDirectory;
};

const prepare = () => {

    if (config.get(configKey.IS_DEBUG)) {
        config.set(configKey.LOG_LEVEL, 0);
    }

    config.set(configKey.DIRECTORY, formatDirectory('.'));
    config.set(configKey.SERVE_HERE_VERSION, packageJson.version);
    config.set(
        configKey.USAGE_TRACKER_ID,
        packageJson[USAGE_TRACKER_ID_KEY].split(EMPTY_STRING).reverse().join(EMPTY_STRING)
    );

    commander
        .version(config.get(configKey.SERVE_HERE_VERSION), '-v, --version')
        .option(
            `-p, --${configKey.PORT} [port]`,