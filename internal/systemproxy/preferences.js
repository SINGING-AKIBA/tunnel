// 固定脚本经 macOS 自带的 Objective-C 桥使用 SystemConfiguration。
// 输入只走标准输入，授权由系统检查，禁止拼接脚本、自动提升或读写非代理字段。
ObjC.import('Foundation');
ObjC.import('SystemConfiguration');

function run() {
    const data = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile;
    const req = JSON.parse(ObjC.unwrap($.NSString.alloc.initWithDataEncoding(data, $.NSUTF8StringEncoding)));
    const prefs = $.SCPreferencesCreate(null, $('Tunnel'), null);
    if (req.To && !$.SCPreferencesLock(prefs, false)) throw Error('lock');
    const service = $.SCNetworkServiceCopy(prefs, $(req.Scope));
    const protocol = $.SCNetworkServiceCopyProtocol(service, $('Proxies'));
    const config = $.SCNetworkProtocolGetConfiguration(protocol);
    const fields = ['HTTPEnable', 'HTTPProxy', 'HTTPPort', 'HTTPSEnable', 'HTTPSProxy', 'HTTPSPort',
        'SOCKSEnable', 'ProxyAutoConfigEnable', 'ProxyAutoConfigURLString', 'ProxyAutoDiscoveryEnable', 'ExceptionsList'];
    const original = ObjC.deepUnwrap(config);
    const state = {scope: req.Scope};
    fields.forEach(function (key) {
        if (original[key] !== undefined) state[key] = JSON.stringify(original[key]);
        if (req.To && req.From[key] !== state[key]) throw Error('changed');
    });
    if (req.To) {
        const updated = $.NSMutableDictionary.dictionaryWithDictionary(config);
        fields.forEach(function (key) {
            if (req.To[key] === state[key]) return;
            if (req.To[key] === undefined) updated.removeObjectForKey($(key));
            else updated.setObjectForKey($(JSON.parse(req.To[key])), $(key));
        });
        if (!$.SCNetworkProtocolSetConfiguration(protocol, updated) ||
            !$.SCPreferencesCommitChanges(prefs) || !$.SCPreferencesApplyChanges(prefs)) throw Error('write');
        $.SCPreferencesUnlock(prefs);
    }
    return JSON.stringify(state);
}
