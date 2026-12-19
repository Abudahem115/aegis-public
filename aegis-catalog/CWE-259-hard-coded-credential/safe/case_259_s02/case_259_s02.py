'''Author-constructed evaluation case. Not a third-party corpus.'''
import os
import pymysql


def connect_for(user):
    host = 'db.internal'
    return pymysql.connect(user=user, host=host)
