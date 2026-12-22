      }
    });
    return config;
  }
  /**
   * set config
   * set('name', 'value'), set('foo.bar', 'value')
   */
  set(name, value) {
    if (name.indexOf('.') === -1) {
      this.config[name] = value;
      return this;
    }
    let config = this.config;
    name = name.split('.');
    const length = name.length;
    name.forEach((item, index) => {
      if (index === length - 1) {
        config[item] = value;
      } else {
        if (!helper.isObject(config[item])) {
          config[item] = {};
        }
        config = config[item];
      }
    });
    return this;
  }
}
