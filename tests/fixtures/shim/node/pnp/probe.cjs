const isNumber = require('is-number');
console.log('PNP_PROBE=' + isNumber('42'));
console.log('LOCAL_DATE=' + Number.isFinite(new Date().getTimezoneOffset()));
